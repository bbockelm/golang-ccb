package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	htaudit "github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// ownPolicy is a policy for a broker with the given addresses of its own.
func ownPolicy(t *testing.T, allow, deny string, own ...string) *jobExitPolicy {
	t.Helper()
	parse := func(list string) []netip.Prefix {
		if list == "" {
			return nil
		}
		ps, err := ParseJobNetworks(list)
		if err != nil {
			t.Fatal(err)
		}
		return ps
	}
	mine := map[netip.Addr]bool{}
	for _, a := range own {
		mine[netip.MustParseAddr(a)] = true
	}
	return &jobExitPolicy{allow: parse(allow), deny: parse(deny),
		ownAddresses: func(context.Context, string) (map[netip.Addr]bool, error) { return mine, nil }}
}

// checkAddr is p's answer for an address, to the flow and to the socket.
func checkAddr(t *testing.T, p *jobExitPolicy, a string) error {
	t.Helper()
	err := p.check(t.Context(), netip.AddrPortFrom(netip.MustParseAddr(a), 80))
	if dialed := p.dialControl(t.Context())("tcp", net.JoinHostPort(a, "80"), nil); (dialed == nil) != (err == nil) {
		t.Errorf("%s: %v for the flow, and %v when it is connected", a, err, dialed)
	}
	return err
}

func TestJobExitPolicy(t *testing.T) {
	const own, ownPrivate, own6, ownULA = "93.184.216.1", "10.0.0.5", "2606:2800:220::1", "fd00:1::5"
	// Refused whatever the allow-list says.
	never := strings.Fields(`127.0.0.1 127.8.8.8 0.0.0.0 0.1.2.3 169.254.169.254 169.254.1.1
		224.0.0.1 239.255.255.250 240.0.0.1 255.255.255.255
		100.100.100.200 168.63.129.16 192.0.0.192
		:: ::1 fe80::1 febf::1 fe80::1%eth0 2606:2800:220::2%eth0 ff02::1 ff05::1 ff0e::1
		fec0::1 100::1 4000::1 5f00::1 fd00:ec2::254 fd20:ce::254
		::ffff:127.0.0.1 ::ffff:0.0.0.0 ::ffff:169.254.169.254 ::ffff:224.0.0.1
		::127.0.0.1 ::8.8.8.8 ::ffff:0:8.8.8.8
		64:ff9b::127.0.0.1 64:ff9b::0.0.0.0 64:ff9b::169.254.169.254 64:ff9b::224.0.0.1 64:ff9b::255.255.255.255
		64:ff9b::8.8.8.8%eth0 64:ff9b:0:0:0:1:808:808
		64:ff9b:1::8.8.8.8 64:ff9b:1:808:8:800::
		2002:808:808::1 2002:7f00:1::1 2002:a00:1::1
		2001:0:808:808::1 2001:0:7f00:1::1 2001::f5ff:fffe`)
	private := "10.0.0.1 172.16.0.1 172.31.255.255 192.168.1.1 100.64.0.1 100.127.255.255 192.0.0.8 192.0.2.1 " +
		"192.88.99.1 198.18.0.1 198.51.100.1 203.0.113.1 fc00::1 fd00::1 fdff::1 2001:db8::1 3fff::1 2001:2::1 2001:10::1 2001:20::1 "
	embedded := "::ffff:10.0.0.1 ::ffff:192.168.1.1 64:ff9b::10.0.0.1 64:ff9b::192.168.1.1 64:ff9b::100.64.0.1 "
	mine := strings.Join([]string{own, ownPrivate, own6, ownULA, "::ffff:" + own, "64:ff9b::" + own, "64:ff9b::" + ownPrivate}, " ")
	const internet4 = "8.8.8.8 93.184.216.34 172.15.0.1 172.32.0.1 100.63.0.1 100.128.0.1 ::ffff:8.8.8.8 64:ff9b::8.8.8.8 "
	const internet6 = "2001:4860:4860::8888 2606:2800:220::2 2001:200::1 2001:db7::1 2003::1 2a00::1 3ffe::1 "
	for _, tc := range []struct{ name, allow, deny, allowed, refused string }{
		{"default", "", "", internet4 + internet6, private + embedded + mine},
		{"all of IPv4", "0.0.0.0/0", "", internet4, internet6 + private + embedded + mine},
		{"all of IPv6", "::/0", "", internet6, internet4 + private + embedded + mine},
		{"everything", "0.0.0.0/0 ::/0", "", internet4 + internet6, private + embedded + mine},
		{"a public range", "93.184.216.0/24 2606:2800::/32", "",
			"93.184.216.34 ::ffff:93.184.216.34 64:ff9b::93.184.216.34 2606:2800:220::2",
			"8.8.8.8 64:ff9b::8.8.8.8 2001:4860:4860::8888 10.0.0.1 " + mine},
		{"a private range", "10.0.0.0/8 fd00::/8", "",
			"10.0.0.1 10.9.9.9 ::ffff:10.0.0.1 64:ff9b::10.0.0.1 fd00::1 fdff::1",
			"8.8.8.8 192.168.1.1 fc00::1 2001:4860:4860::8888 " + mine},
		{"a range wider than a private one", "10.0.0.0/7 2001:c00::/22 f000::/4", "",
			"11.0.0.1 2001:db7::1", "10.0.0.1 2001:db8::1 fd00::1"},
		{"the broker itself", "10.0.0.5 93.184.216.1/32 2606:2800:220::1 fd00:1::5/128", "",
			mine, "10.0.0.6 93.184.216.2 2606:2800:220::2 fd00:1::6"},
		{"IPv4 as IPv6", "::ffff:10.0.0.0/104 ::ffff:8.8.8.8", "", "10.1.2.3 8.8.8.8", "8.8.4.4 11.0.0.1"},
		{"under the translator's prefix", "64:ff9b::/96", "", "", internet4 + internet6 + private},
		{"what is never allowed", "127.0.0.0/8 127.0.0.1 169.254.169.254 224.0.0.1 0.0.0.0/0 ::1 fe80::/10 ff00::/8 " +
			"::ffff:127.0.0.1 100.100.100.200 192.0.0.192 64:ff9b:1::/48 2002::/16 2001::/32 fd00:ec2::254 ::/96 fec0::/10 ::/0", "", "8.8.8.8 2003::1", ""},

		{"denied by default", "", "8.8.8.0/24 2001:4860::/32",
			"93.184.216.34 2606:2800:220::2",
			"8.8.8.8 ::ffff:8.8.8.8 64:ff9b::8.8.8.8 2001:4860:4860::8888 " + private + mine},
		{"denied though allowed", "8.8.8.8 10.0.0.0/8 2001:4860:4860::8888 fd00::/8 10.0.0.5 2606:2800:220::1",
			"8.8.0.0/16 10.1.0.0/16 2001:4860::/32 fd00:2::/32 10.0.0.5 2606:2800:220::1",
			"10.2.0.1 fd00:3::1",
			"8.8.8.8 10.1.0.1 64:ff9b::10.1.0.1 ::ffff:10.1.0.1 2001:4860:4860::8888 fd00:2::1 " + mine},
		{"all of IPv4 denied", "", "0.0.0.0/0", internet6, internet4},
		{"all of IPv6 denied", "", "::/0", "8.8.8.8 ::ffff:8.8.8.8", internet6 + "64:ff9b::8.8.8.8"},
		{"the translator denied", "", "64:ff9b::/96", "8.8.8.8 ::ffff:8.8.8.8", "64:ff9b::8.8.8.8"},
		{"denied as IPv6", "", "::ffff:8.8.8.0/120 ::ffff:93.184.216.34", "8.8.4.4", "8.8.8.8 93.184.216.34 64:ff9b::8.8.8.8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := ownPolicy(t, tc.allow, tc.deny, own, ownPrivate, own6, ownULA)
			for _, a := range strings.Fields(tc.allowed) {
				if err := checkAddr(t, p, a); err != nil {
					t.Error(err)
				}
			}
			for _, a := range append(strings.Fields(tc.refused), never...) {
				if checkAddr(t, p, a) == nil {
					t.Errorf("%s is allowed", a)
				}
			}
		})
	}
}

// The socket's address is judged when it connects, whatever was said of the
// flow before.
func TestJobExitChecksTheDial(t *testing.T) {
	host := nonLoopbackIPv4(t)
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	allow, _ := ParseJobNetworks(host + "/31")
	broker := func(deny []netip.Prefix) *Server {
		_, srv, _ := startAuditServer(t, AuditEvents{}, func(c *Config) {
			c.OutboundProxy, c.VPNExit, c.VPNTargetAllowlist, c.VPNTargetDenylist = true, true, allow, deny
		})
		return srv
	}
	// The host gets the address between the two.
	asked, srv := 0, broker(nil)
	srv.jobExit.ownEvery = 1
	srv.jobExit.ownAddresses = func(context.Context, string) (map[netip.Addr]bool, error) {
		asked++
		return map[netip.Addr]bool{netip.MustParseAddr(host): asked > 1}, nil
	}
	_, err = srv.outbound.connect(t.Context(), jobTargetTCP+ln.Addr().String(), 8)
	if err == nil || !strings.Contains(err.Error(), "own address") || asked != 2 {
		t.Errorf("after asking %d times: %v", asked, err)
	}

	srv = broker(allow)
	for _, target := range []string{jobTargetTCP, jobTargetUDP} {
		_, err = srv.outbound.connect(t.Context(), target+ln.Addr().String(), 8)
		if !errors.As(err, new(targetRefused)) || !strings.Contains(err.Error(), "CCB_VPN_TARGET_DENYLIST") {
			t.Errorf("%s to a denied address: %v", target, err)
		}
	}
}

func TestOwnAddresses(t *testing.T) {
	for public, want := range map[string]string{
		"93.184.216.1:9618": "93.184.216.1", "<93.184.216.1:9618>": "93.184.216.1",
		"[2606:2800:220::1]:9618": "2606:2800:220::1", "<[2606:2800:220::1]:9618?sock=ccb>": "2606:2800:220::1",
		"[::ffff:93.184.216.1]:9618": "93.184.216.1",
	} {
		own, err := ownAddresses(t.Context(), public)
		if err != nil || !own[netip.MustParseAddr(want)] || !own[netip.MustParseAddr(nonLoopbackIPv4(t))] {
			t.Errorf("%s: %v, %v", public, own, err)
		}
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
	allow, _ := ParseJobNetworks(host)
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

func TestParseJobNetworks(t *testing.T) {
	got, err := ParseJobNetworks("10.1.2.3, 10.1.2.3/8 2001:db8::1\t2001:db8::1/32,::ffff:10.1.2.3 ::ffff:10.1.2.3/104, ::/0 fe80::1%eth0")
	const want = "[10.1.2.3/32 10.0.0.0/8 2001:db8::1/128 2001:db8::/32 10.1.2.3/32 10.0.0.0/8 ::/0 fe80::1/128]"
	if err != nil || fmt.Sprint(got) != want {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", " , ", "*", "example.org", "10.0.0.0/33", "::/129", "10.0.0.1:80", "[::1]", "10.1", "8.8.8.8 nonsense"} {
		if got, err := ParseJobNetworks(bad); err == nil {
			t.Errorf("%q is accepted, as %v", bad, got)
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

// anySender is a Config.VPNAuthorizer that takes jobs' traffic from everyone.
func anySender(string, string) bool { return true }

// jobBrokers is a local broker and the exit that is its next hop.
func jobBrokers(t *testing.T, mod func(exit *Config)) (local *Server, exit *Server, localAudit, exitAudit *fakeJournal) {
	t.Helper()
	exitAddr, exit, exitAudit := startAuditServer(t, AuditEvents{Requests: true}, func(c *Config) {
		c.OutboundProxy, c.VPNExit, c.VPNAuthorizer = true, true, anySender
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
	allow, err := ParseJobNetworks(host)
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
	context.AfterFunc(untilDeadline(t), func() { _ = near.Close() })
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
	allow, _ := ParseJobNetworks(host)
	local, _, _, _ := jobBrokers(t, func(c *Config) { c.VPNTargetAllowlist = allow })
	app, sock := net.Pipe() // the job's datagram socket: a write is a datagram
	go func() {
		_ = local.JobNetwork().Relay(t.Context(), JobFlow{Network: "udp", Dst: netip.MustParseAddrPort(pc.LocalAddr().String())},
			func() (net.Conn, error) { return vpnwire.NewDatagramStream(sock), nil })
	}()
	defer func() { _ = app.Close() }()
	context.AfterFunc(untilDeadline(t), func() { _ = app.Close() })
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
	allow, _ := ParseJobNetworks(host)

	addr, srv, _ := startAuditServer(t, AuditEvents{}, func(c *Config) {
		c.OutboundProxy, c.VPNExit, c.VPNAuthorizer = true, true, anySender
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
		c.OutboundProxy, c.VPNExit, c.VPNAuthorizer = true, true, anySender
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

// The name in the broker's public address is looked up apart from the checks,
// which wait for it only until it has once succeeded.
func TestJobExitPolicyNamedAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mine := netip.MustParseAddr("93.184.216.1")
		otherPort, minePort := netip.MustParseAddrPort("8.8.8.8:80"), netip.AddrPortFrom(mine, 80)
		var mu sync.Mutex
		answer, err, stall := []netip.Addr(nil), error(errors.New("no such host")), false
		p := &jobExitPolicy{public: "<ccb.example.org:9618>",
			ownAddresses: func(context.Context, string) (map[netip.Addr]bool, error) { return map[netip.Addr]bool{}, nil },
			lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
				mu.Lock()
				a, e, s := answer, err, stall
				mu.Unlock()
				if host != "ccb.example.org" {
					t.Errorf("looked up %q", host)
				}
				if s {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return a, e
			}}
		set := func(a []netip.Addr, e error, s bool) {
			mu.Lock()
			defer mu.Unlock()
			answer, err, stall = a, e, s
		}
		if p.check(t.Context(), otherPort) == nil {
			t.Error("allowed before the broker's name was looked up")
		}
		set([]netip.Addr{mine}, nil, false)
		time.Sleep(jobOwnAddressesRetry)
		if e := p.check(t.Context(), otherPort); e != nil {
			t.Error(e)
		}
		if p.check(t.Context(), minePort) == nil {
			t.Error("the address of the broker's name is allowed")
		}
		// The name no longer resolves, and each lookup takes its time.
		set(nil, nil, true)
		time.Sleep(jobOwnAddressesEvery)
		start := time.Now()
		for range 3 {
			if p.check(t.Context(), minePort) == nil {
				t.Error("the address of the broker's name is allowed while it is looked up again")
			}
			if e := p.check(t.Context(), otherPort); e != nil {
				t.Error(e)
			}
		}
		if took := time.Since(start); took != 0 {
			t.Errorf("checks waited %s for the lookup", took)
		}
		synctest.Wait()
		time.Sleep(10 * time.Second)
		if p.check(t.Context(), minePort) == nil {
			t.Error("the address of the broker's name is allowed once it cannot be looked up again")
		}
		time.Sleep(10 * time.Second) // for the lookup that check started
	})
}

// With jobs' flows alone in the audit journal, each broker records a job's
// flow, and neither the question whether the exit carries jobs' traffic nor a
// daemon's connection.
func TestAuditJobFlowsAlone(t *testing.T) {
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
	allow, err := ParseJobNetworks(host)
	if err != nil {
		t.Fatal(err)
	}
	exitAddr, _, exitAudit := startAuditServer(t, AuditEvents{JobFlows: true}, func(c *Config) {
		c.OutboundProxy, c.VPNExit, c.VPNAuthorizer, c.VPNTargetAllowlist = true, true, anySender, allow
	})
	_, local, localAudit := startAuditServer(t, AuditEvents{JobFlows: true}, func(c *Config) {
		c.OutboundNextHop, c.OutboundNextHopSecurity = "<"+exitAddr+">", plaintextSec()
	})
	jn := local.JobNetwork()
	if _, err := jn.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	daemon, err := local.outbound.connect(t.Context(), "<"+ln.Addr().String()+">", 8)
	if err != nil {
		t.Fatal(err)
	}
	_ = daemon.Close()
	near, far := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- jn.Relay(t.Context(), JobFlow{Network: "tcp", Dst: netip.MustParseAddrPort(ln.Addr().String()), UID: 1234, Label: "job"},
			func() (net.Conn, error) { return far, nil })
	}()
	if _, err := near.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(near, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	_ = near.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the exit's record", func() bool { return len(exitAudit.of(recordRequest)) >= 1 })
	waitFor(t, "the local record", func() bool { return len(localAudit.of(recordRequest)) >= 1 })
	for who, j := range map[string]*fakeJournal{"exit": exitAudit, "local": localAudit} {
		recs := j.of(recordRequest)
		if len(recs) != 1 || !strings.HasPrefix(recs[0].Subject, jobTargetTCP) {
			t.Errorf("the %s broker recorded %d requests: %+v", who, len(recs), recs)
		}
	}
}
