package proxytest

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

// UDPNet is a network of UDP sockets in memory, for a testing/synctest bubble,
// in which a real socket would keep time from passing. Like UDPRelay it stands
// between clients and servers as a site's firewall and NAT do.
type UDPNet struct {
	// Delay is how long a datagram takes. NATIdle, if set, is how long the NAT
	// remembers a client that sends nothing. Set them before any traffic.
	Delay   time.Duration
	NATIdle time.Duration

	mu       sync.Mutex
	maxSize  int // as UDPRelay's
	nextPort uint16
	sockets  map[netip.AddrPort]*memSocket
	// outside is the address a client is seen at, and inside the client seen
	// at an address.
	outside map[netip.AddrPort]netip.AddrPort
	inside  map[netip.AddrPort]*memSocket
}

// NewUDPNet returns a network that passes everything, in 5 ms.
func NewUDPNet() *UDPNet {
	return &UDPNet{Delay: 5 * time.Millisecond, maxSize: -1, nextPort: 10000,
		sockets: make(map[netip.AddrPort]*memSocket),
		outside: make(map[netip.AddrPort]netip.AddrPort),
		inside:  make(map[netip.AddrPort]*memSocket)}
}

func (n *UDPNet) set(size int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.maxSize = size
}

// Block, DropOver and Unblock are UDPRelay's.
func (n *UDPNet) Block()            { n.set(0) }
func (n *UDPNet) DropOver(size int) { n.set(size) }
func (n *UDPNet) Unblock()          { n.set(-1) }

// Server opens a socket at 192.0.2.1 and port, reached without the NAT.
func (n *UDPNet) Server(port uint16) net.PacketConn {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.open(netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), port))
}

// Client opens a socket behind the NAT.
func (n *UDPNet) Client(string) (net.PacketConn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nextPort++
	s := n.open(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), n.nextPort))
	n.mapClient(s)
	return s, nil
}

// Rebind has the NAT forget every client, which is seen at another address
// from then on.
func (n *UDPNet) Rebind() {
	n.mu.Lock()
	defer n.mu.Unlock()
	clients := n.inside
	n.inside = make(map[netip.AddrPort]*memSocket)
	for _, s := range clients {
		n.mapClient(s)
	}
}

func (n *UDPNet) open(at netip.AddrPort) *memSocket {
	s := &memSocket{net: n, addr: at, wake: make(chan struct{}, 1)}
	n.sockets[at] = s
	return s
}

func (n *UDPNet) mapClient(s *memSocket) {
	n.nextPort++
	seen := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, 1}), n.nextPort)
	n.outside[s.addr], n.inside[seen] = seen, s
}

// send passes a datagram on, with n.mu held.
func (n *UDPNet) send(s *memSocket, to netip.AddrPort, b []byte) {
	if n.maxSize >= 0 && len(b) > n.maxSize {
		return
	}
	now, from := time.Now(), s.addr
	dst := n.sockets[to]
	if seen, ok := n.outside[s.addr]; ok {
		from, s.sent = seen, now
	} else if dst = n.inside[to]; dst != nil && n.NATIdle > 0 && now.Sub(dst.sent) > n.NATIdle {
		return
	}
	if dst == nil {
		return
	}
	dst.queue = append(dst.queue, memDatagram{at: now.Add(n.Delay), from: from, data: append([]byte(nil), b...)})
	dst.signal()
}

type memDatagram struct {
	at   time.Time
	from netip.AddrPort
	data []byte
}

// memSocket is a net.PacketConn with one reader. Its state is under net.mu.
type memSocket struct {
	net      *UDPNet
	addr     netip.AddrPort
	wake     chan struct{} // something a blocked read must look at
	queue    []memDatagram
	deadline time.Time
	sent     time.Time
	closed   bool
}

func (s *memSocket) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *memSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, wait, err := s.read(b)
		if err != nil || from != nil {
			return n, from, err
		}
		t := time.NewTimer(wait)
		select {
		case <-s.wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// read returns a datagram that has arrived, or how long to wait for one.
func (s *memSocket) read(b []byte) (int, net.Addr, time.Duration, error) {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	now, wait := time.Now(), time.Hour
	if s.closed {
		return 0, nil, 0, net.ErrClosed
	}
	if !s.deadline.IsZero() {
		if wait = s.deadline.Sub(now); wait <= 0 {
			return 0, nil, 0, os.ErrDeadlineExceeded
		}
	}
	if len(s.queue) == 0 {
		return 0, nil, wait, nil
	}
	d := s.queue[0]
	if in := d.at.Sub(now); in > 0 {
		return 0, nil, min(wait, in), nil
	}
	s.queue = s.queue[1:]
	return copy(b, d.data), net.UDPAddrFromAddrPort(d.from), 0, nil
}

func (s *memSocket) WriteTo(b []byte, to net.Addr) (int, error) {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	if s.closed {
		return 0, net.ErrClosed
	}
	s.net.send(s, to.(*net.UDPAddr).AddrPort(), b)
	return len(b), nil
}

func (s *memSocket) Close() error {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	s.closed = true
	if s.net.sockets[s.addr] == s {
		delete(s.net.sockets, s.addr)
	}
	s.signal()
	return nil
}

func (s *memSocket) SetReadDeadline(t time.Time) error {
	s.net.mu.Lock()
	defer s.net.mu.Unlock()
	s.deadline = t
	s.signal()
	return nil
}

func (s *memSocket) LocalAddr() net.Addr              { return net.UDPAddrFromAddrPort(s.addr) }
func (s *memSocket) SetDeadline(t time.Time) error    { return s.SetReadDeadline(t) }
func (s *memSocket) SetWriteDeadline(time.Time) error { return nil }

// SetReadBuffer and SetWriteBuffer are what QUIC asks of a socket.
func (s *memSocket) SetReadBuffer(int) error  { return nil }
func (s *memSocket) SetWriteBuffer(int) error { return nil }

// NoTCP is a listener that nobody connects to, for a server in a bubble.
type NoTCP struct {
	once   sync.Once
	closed chan struct{}
}

// NewNoTCP returns one.
func NewNoTCP() *NoTCP { return &NoTCP{closed: make(chan struct{})} }

// Accept waits for Close.
func (l *NoTCP) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}
func (l *NoTCP) Close() error { l.once.Do(func() { close(l.closed) }); return nil }

// Done is closed with the listener.
func (l *NoTCP) Done() <-chan struct{} { return l.closed }
func (l *NoTCP) Addr() net.Addr        { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443} }
