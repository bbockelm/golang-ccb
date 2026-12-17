//go:build unix

package vpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// slowReader has the job's kernel take little that the job has not read.
func (j *job) slowReader() {
	j.t.Helper()
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 4096, Max: 4096}
	if terr := j.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv); terr != nil {
		j.t.Fatal(terr)
	}
}

// A flow counts for as long as anything of it waits for the job, though both
// ends have finished and the relay has ended.
func TestFlowCountsUntilTaken(t *testing.T) {
	n := newFakeNet()
	const size = 20 << 10 // the job's kernel takes 4 KiB
	dst := n.serve("93.184.216.34:80", func(c net.Conn) {
		_, _ = c.Write(make([]byte, size))
		_ = c.Close()
	})
	path, _ := startServer(t, Config{Network: n, MaxFlows: 3})
	j := startJob(t, path, vpnwire.Hello{})
	j.slowReader()
	var flows []net.Conn
	for range 3 {
		c := j.mustDial(dst)
		_ = c.(*gonet.TCPConn).CloseWrite()
		flows = append(flows, c)
	}
	eventually(t, "the relays to end", func() bool { return n.relaying.Load() == 0 })
	for range 5 {
		if _, err := j.dial(dst); err == nil {
			t.Fatal("another flow opened")
		}
	}
	if got, err := io.Copy(io.Discard, flows[0]); got != size || err != nil {
		t.Errorf("read %d bytes of %d, %v", got, size, err)
	}
	eventually(t, "room for another flow", func() bool { _, err := j.dial(dst); return err == nil })
}

// relayFunc is a Network that relays with a function of its own.
type relayFunc struct {
	*fakeNet
	relay func(ctx context.Context, accept func() (net.Conn, error)) error
}

func (n relayFunc) Relay(ctx context.Context, _ ccbserver.JobFlow, accept func() (net.Conn, error)) error {
	return n.relay(ctx, accept)
}

// What a job does not take is bounded in writes as well as bytes.
func TestShortWritesBounded(t *testing.T) {
	for _, size := range []int{1, 1 << 10, 32 << 10} {
		wrote := make(chan int, 1)
		n := relayFunc{newFakeNet(), func(_ context.Context, accept func() (net.Conn, error)) error {
			c, err := accept()
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			count := 0
			for b := make([]byte, size); ; count++ {
				_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				if _, err := c.Write(b); err != nil {
					wrote <- count
					return err
				}
			}
		}}
		path, _ := startServer(t, Config{Network: n})
		j := startJob(t, path, vpnwire.Hello{})
		j.slowReader()
		j.mustDial(netip.MustParseAddrPort("93.184.216.34:80"))
		count := <-wrote
		t.Logf("%d writes of %d bytes", count, size)
		if count*size > flowBuffer+16<<10 || count > 4096 {
			t.Errorf("%d writes of %d bytes are held", count, size)
		}
		if size >= 1<<10 && count*size < flowBuffer/2 {
			t.Errorf("only %d writes of %d bytes are held", count, size)
		}
	}
}

func TestUDPQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, size := range []int{0, 1, 8 << 10} {
			near, far := net.Pipe()
			u := newUDPConn(near)
			most := maxQueuedDatagrams
			if size > 0 {
				most = min(most, maxQueuedDatagramBytes/size)
			}
			for range 3 * maxQueuedDatagrams {
				if _, err := far.Write(make([]byte, size)); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Wait()
			buf := make([]byte, 1<<16)
			for i := range most {
				if n, err := u.Read(buf); n != size || err != nil {
					t.Fatalf("datagram %d of %d bytes: %d, %v", i, size, n, err)
				}
			}
			start := time.Now()
			_ = u.SetReadDeadline(start.Add(time.Minute))
			time.AfterFunc(30*time.Second, func() { _ = u.SetReadDeadline(start.Add(2 * time.Minute)) })
			if _, err := u.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != 2*time.Minute {
				t.Errorf("%d bytes: %v after %s, want the deadline after 2m", size, err, time.Since(start))
			}
			_ = u.SetReadDeadline(time.Time{})
			go func() { _, _ = far.Write([]byte("late")); _ = far.Close() }()
			if n, err := u.Read(buf); string(buf[:n]) != "late" || err != nil {
				t.Errorf("read %q, %v", buf[:n], err)
			}
			if _, err := u.Read(buf); !errors.Is(err, io.EOF) {
				t.Errorf("after the end: %v", err)
			}
			_ = u.Close()
		}
	})
}

func TestMemory(t *testing.T) {
	m := &memory{max: 16 * flowMemory}
	m.session(2)
	flows := int64(0)
	for m.take(flows) {
		flows++
	}
	if flows != 8 {
		t.Errorf("one of two sessions got %d flows of 16", flows)
	}
	m.session(2) // two more
	other := int64(0)
	for m.take(other) {
		other++
	}
	if other != 4 {
		t.Errorf("one of four sessions got %d flows of 16", other)
	}
	for range 4 {
		if !m.take(0) {
			t.Error("a session with no flows was refused one with memory left")
		}
	}
	if m.take(0) {
		t.Error("more was taken than there is")
	}
	m.give()
	if !m.take(0) {
		t.Error("what was given back cannot be taken")
	}
}

// The flows of all sessions share the memory, and one refused for it is
// refused like one over the session's own cap.
func TestMemoryIsShared(t *testing.T) {
	n := newFakeNet()
	dst := n.serve("93.184.216.34:80", echo)
	path, _ := startServer(t, Config{Network: n, MaxMemory: 3 * flowMemory})
	a, b := startJob(t, path, vpnwire.Hello{}), startJob(t, path, vpnwire.Hello{})
	a.mustDial(dst)
	first := b.mustDial(dst)
	if _, err := a.dial(dst); err == nil {
		t.Error("one of two jobs got two thirds of the memory")
	}
	_ = first.Close()
	_ = b.conn.Close()
	eventually(t, "the other job to end", func() bool { return n.sessions.Load() == 1 })
	for range 2 {
		eventually(t, "its memory", func() bool { _, err := a.dial(dst); return err == nil })
	}
}

func hostIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
			return p.Addr().String()
		}
	}
	t.Skip("this host has only loopback addresses")
	return ""
}

// What a connection's far end sees of how it ends is what the near end did,
// through the broker's own relay, or through a broker whose exit is across a
// tunnel. A reset is seen before the relay would give up on the other side.
func TestEndsAsTheOtherSideDid(t *testing.T) {
	host := hostIPv4(t)
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	allow, err := ccbserver.ParseJobNetworks(host)
	if err != nil {
		t.Fatal(err)
	}
	exit := ccbserver.Config{OutboundProxy: true, VPNExit: true, VPNTargetAllowlist: allow,
		VPNAuthorizer: func(string, string) bool { return true }}
	t.Run("own exit", func(t *testing.T) {
		endsAsTheOtherSideDid(t, ln, startBroker(t, exit))
	})
	t.Run("through another broker", func(t *testing.T) {
		far := startBroker(t, exit)
		local := startBroker(t, ccbserver.Config{OutboundNextHop: "<" + far.PublicAddress() + ">", OutboundNextHopSecurity: plaintext()})
		endsAsTheOtherSideDid(t, ln, local)
	})
	t.Run("across a tunnel", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tunnel := "tcp://" + l.Addr().String()
		_ = l.Close()
		exit.CarrierListen = tunnel
		startBroker(t, exit)
		// The exit listens for the tunnel once it is serving; a session that
		// came first would find no exit.
		eventually(t, "the exit's tunnel", func() bool {
			c, err := net.Dial("tcp", l.Addr().String())
			if err == nil {
				_ = c.Close()
			}
			return err == nil
		})
		local := startBroker(t, ccbserver.Config{OutboundNextHop: tunnel, OutboundNextHopSecurity: plaintext()})
		endsAsTheOtherSideDid(t, ln, local)
	})
}

func plaintext() *security.SecurityConfig {
	return &security.SecurityConfig{AuthMethods: []security.AuthMethod{}, Authentication: security.SecurityNever,
		Encryption: security.SecurityNever, Integrity: security.SecurityNever,
		RemoteVersion: fmt.Sprintf("$CondorVersion: %s 2026-06-21 BuildID: test $", ccb.StreamingMinVersion)}
}

// startBroker serves a broker until the test ends.
func startBroker(t *testing.T, cfg ccbserver.Config) *ccbserver.Server {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.PublicAddress, cfg.Security, cfg.Logger = l.Addr().String(), plaintext(), slog.New(slog.DiscardHandler)
	cfg.RequestTimeout = 5 * time.Second
	srv, err := ccbserver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx, l) }()
	t.Cleanup(func() { cancel(); <-done })
	return srv
}

// dialAbortable connects from the job, keeping the endpoint so that the job
// can reset the connection.
func (j *job) dialAbortable(dst netip.AddrPort) (*gonet.TCPConn, tcpip.Endpoint) {
	j.t.Helper()
	var wq waiter.Queue
	ep, terr := j.stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if terr != nil {
		j.t.Fatal(terr)
	}
	entry, connected := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	terr = ep.Connect(fullAddr(dst))
	if _, ok := terr.(*tcpip.ErrConnectStarted); ok {
		select {
		case <-connected:
		case <-time.After(10 * time.Second):
			j.t.Fatal("the connection was not made")
		}
		terr = ep.LastError()
	}
	if terr != nil {
		j.t.Fatal(terr)
	}
	c := gonet.NewTCPConn(&wq, ep)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	j.t.Cleanup(func() { _ = c.Close() })
	return c, ep
}

func endsAsTheOtherSideDid(t *testing.T, ln net.Listener, broker *ccbserver.Server) {
	path, _ := startServer(t, Config{Network: broker.JobNetwork()})
	j := startJob(t, path, vpnwire.Hello{})
	dst := netip.MustParseAddrPort(ln.Addr().String())

	for _, tc := range []struct {
		name  string
		end   func(job *gonet.TCPConn, ep tcpip.Endpoint, server *net.TCPConn) (far net.Conn)
		reset bool
	}{
		{"the server resets", func(job *gonet.TCPConn, _ tcpip.Endpoint, server *net.TCPConn) net.Conn {
			_ = server.SetLinger(0)
			_ = server.Close()
			return job
		}, true},
		{"the job resets", func(_ *gonet.TCPConn, ep tcpip.Endpoint, server *net.TCPConn) net.Conn {
			ep.Abort()
			return server
		}, true},
		{"the server ends", func(job *gonet.TCPConn, _ tcpip.Endpoint, server *net.TCPConn) net.Conn {
			_ = server.CloseWrite()
			return job
		}, false},
		{"the job ends", func(job *gonet.TCPConn, _ tcpip.Endpoint, server *net.TCPConn) net.Conn {
			_ = job.CloseWrite()
			return server
		}, false},
		{"the session ends", func(_ *gonet.TCPConn, _ tcpip.Endpoint, server *net.TCPConn) net.Conn {
			_ = j.conn.Close()
			return server
		}, true},
	} {
		c, ep := j.dialAbortable(dst)
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range [][2]net.Conn{{c, s}, {s, c}} {
			_ = d[1].SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = d[0].Write([]byte("part"))
			if _, err := io.ReadFull(d[1], make([]byte, 4)); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		}
		far := tc.end(c, ep, s.(*net.TCPConn))
		// Well before the relay's 5 s wait for what is still on its way.
		_ = far.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = far.Read(make([]byte, 1))
		var timeout net.Error
		if err == nil || errors.Is(err, io.EOF) == tc.reset || errors.As(err, &timeout) && timeout.Timeout() {
			t.Errorf("%s: the far end read %v; a reset is %v", tc.name, err, tc.reset)
		}
		_ = s.Close()
	}
}
