//go:build unix

package vpn

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// The tests run sessions as htc-ccb-vpn opens them, over a real unix socket.
// A socket pair stands in for the tun, and a second IP stack for the kernel of
// the job's network namespace.

// fakeNet is a Network whose destinations are functions here.
type fakeNet struct {
	mu       sync.Mutex
	tcp      map[netip.AddrPort]func(net.Conn)
	flows    []ccbserver.JobFlow
	noExit   error
	udp      func(dst netip.AddrPort, c net.Conn) // nil: the exit has no UDP
	sessions atomic.Int64                         // open now
	refused  atomic.Int64
	relaying atomic.Int64 // flows open now
}

func newFakeNet() *fakeNet {
	return &fakeNet{tcp: map[netip.AddrPort]func(net.Conn){}}
}

func (n *fakeNet) serve(addr string, f func(net.Conn)) netip.AddrPort {
	n.mu.Lock()
	defer n.mu.Unlock()
	ap := netip.MustParseAddrPort(addr)
	n.tcp[ap] = f
	return ap
}

func (n *fakeNet) Check(context.Context) (ccbserver.JobExit, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return ccbserver.JobExit{UDP: n.udp != nil}, n.noExit
}

// Dial connects over a socket pair rather than a net.Pipe, so that each side
// can write without the other reading, as over a network.
func (n *fakeNet) Dial(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f := n.tcp[dst]
	if f == nil {
		return nil, errors.New("unreachable")
	}
	near, far, err := streamPair()
	if err != nil {
		return nil, err
	}
	go f(far)
	return near, nil
}

func (n *fakeNet) Relay(ctx context.Context, f ccbserver.JobFlow, accept func() (net.Conn, error)) error {
	n.mu.Lock()
	n.flows = append(n.flows, f)
	serveUDP := n.udp
	n.mu.Unlock()
	var target net.Conn
	var err error
	if f.Network == "udp" {
		var far net.Conn
		if target, far, err = streamPair(); err == nil {
			go serveUDP(f.Dst, far)
		}
	} else {
		target, err = n.Dial(ctx, f.Dst)
	}
	if err != nil {
		return err
	}
	defer func() { _ = target.Close() }()
	inside, err := accept()
	if err != nil {
		return err
	}
	n.relaying.Add(1)
	defer n.relaying.Add(-1)
	defer context.AfterFunc(ctx, func() { _ = inside.Close(); _ = target.Close() })()
	var wg sync.WaitGroup
	for _, d := range [][2]net.Conn{{inside, target}, {target, inside}} {
		wg.Go(func() {
			_, _ = io.Copy(d[0], d[1])
			_ = d[0].(interface{ CloseWrite() error }).CloseWrite()
		})
	}
	wg.Wait()
	return inside.Close()
}

func (n *fakeNet) SessionStarted() func() {
	n.sessions.Add(1)
	return func() { n.sessions.Add(-1) }
}
func (n *fakeNet) SessionRefused() { n.refused.Add(1) }

func streamPair() (a, b net.Conn, err error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, err
	}
	var cs [2]net.Conn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "pair")
		cs[i], err = net.FileConn(f)
		_ = f.Close()
		if err != nil {
			return nil, nil, err
		}
	}
	return cs[0], cs[1], nil
}

// echo returns what it is sent, and closes when its client stops sending.
func echo(c net.Conn) {
	_, _ = io.Copy(c, c)
	_ = c.Close()
}

// startServer serves net's sessions on a socket, for this user unless cfg says
// otherwise.
func startServer(t testing.TB, cfg Config) (path string, stop func()) {
	t.Helper()
	// t.TempDir's path can be too long for a unix socket.
	dir, err := os.MkdirTemp("", "vpn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path = filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowUID == nil {
		me := uint32(os.Getuid())
		cfg.AllowUID = func(uid uint32) bool { return uid == me }
	}
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = []netip.AddrPort{testResolver}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	cfg.openTun = func(fd int) (tun, error) { return newFDTun(fd) }
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Serve(ctx, l) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return path, stop
}

func dialBroker(t testing.TB, path string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// tunPair returns the two ends of an interface: what the client hands the
// broker, and the side the job's kernel is on.
func tunPair(t testing.TB) (offer, kernel int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 1<<20)
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	}
	t.Cleanup(func() { _ = unix.Close(fds[0]) })
	return fds[0], fds[1]
}

// job is a namespace with a session: its kernel's stack, and the connection
// that keeps the session.
type job struct {
	t     testing.TB
	stack *stack.Stack
	conn  *net.UnixConn
	plan  vpnwire.Plan
	tun   int // the client's own descriptor of the interface
}

func startJob(t testing.TB, path string, h vpnwire.Hello) *job {
	t.Helper()
	offer, kernel := tunPair(t)
	c := dialBroker(t, path)
	plan, err := vpnwire.Offer(c, h, offer, 10*time.Second)
	if err != nil {
		_ = unix.Close(kernel)
		t.Fatal(err)
	}
	return &job{t: t, stack: kernelStack(t, kernel, plan), conn: c, plan: plan, tun: offer}
}

func kernelStack(t testing.TB, fd int, plan vpnwire.Plan) *stack.Stack {
	t.Helper()
	tn, err := newFDTun(fd)
	if err != nil {
		t.Fatal(err)
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	l := &link{tun: tn, mtu: uint32(plan.MTU)}
	if terr := s.CreateNIC(nicID, l); terr != nil {
		t.Fatal(terr)
	}
	addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{
		Address: tcpip.AddrFrom4(plan.Address.Addr().As4()), PrefixLen: plan.Address.Bits()}}
	if terr := s.AddProtocolAddress(nicID, addr, stack.AddressProperties{}); terr != nil {
		t.Fatal(terr)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1<<16)
		for {
			n, err := tn.read(buf)
			if err != nil || n == 0 {
				return
			}
			l.deliver(buf[:n])
		}
	}()
	t.Cleanup(func() {
		_ = tn.Close()
		<-done
		s.Close()
		s.Wait()
	})
	return s
}

func fullAddr(ap netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(ap.Addr().As4()), Port: ap.Port()}
}

// dial connects from the job, for at most 10 seconds.
func (j *job) dial(dst netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := gonet.DialContextTCP(ctx, j.stack, fullAddr(dst), ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	j.t.Cleanup(func() { _ = c.Close() })
	return c, nil
}

func (j *job) mustDial(dst netip.AddrPort) net.Conn {
	j.t.Helper()
	c, err := j.dial(dst)
	if err != nil {
		j.t.Fatalf("dialing %s: %v", dst, err)
	}
	return c
}

func (j *job) dialUDP(dst netip.AddrPort) net.Conn {
	j.t.Helper()
	to := fullAddr(dst)
	c, err := gonet.DialUDP(j.stack, nil, &to, ipv4.ProtocolNumber)
	if err != nil {
		j.t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	j.t.Cleanup(func() { _ = c.Close() })
	return c
}

// eventually waits for ok to hold.
func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
