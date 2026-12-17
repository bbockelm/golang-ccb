package proxytest

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// UDPRelay forwards UDP between clients and one server, as a NAT does, and
// can be told to misbehave as a site's network does.
type UDPRelay struct {
	t      *testing.T
	sock   *net.UDPConn
	server *net.UDPAddr

	// maxSize is the largest datagram forwarded, in either direction: 0 drops
	// everything, and a negative number nothing.
	maxSize atomic.Int64
	seen    atomic.Int64

	mu      sync.Mutex
	clients map[string]*net.UDPConn
	closed  bool
}

// NewUDPRelay relays to server, a host:port, until the test ends.
func NewUDPRelay(t *testing.T, server string) *UDPRelay {
	t.Helper()
	return NewUDPRelayAt(t, "127.0.0.1:0", server)
}

// NewUDPRelayAt is NewUDPRelay with the host:port clients send to.
func NewUDPRelayAt(t *testing.T, listen, server string) *UDPRelay {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		t.Fatal(err)
	}
	at, err := net.ResolveUDPAddr("udp4", listen)
	if err != nil {
		t.Fatal(err)
	}
	sock, err := net.ListenUDP("udp4", at)
	if err != nil {
		t.Fatal(err)
	}
	r := &UDPRelay{t: t, sock: sock, server: addr, clients: make(map[string]*net.UDPConn)}
	r.maxSize.Store(-1)
	go r.fromClients()
	t.Cleanup(r.close)
	return r
}

// Addr is the host:port clients send to.
func (r *UDPRelay) Addr() string { return r.sock.LocalAddr().String() }

// Seen is how many datagrams clients have sent.
func (r *UDPRelay) Seen() int64 { return r.seen.Load() }

// Block drops everything from now on.
func (r *UDPRelay) Block() { r.maxSize.Store(0) }

// DropOver drops datagrams of more than n bytes from now on.
func (r *UDPRelay) DropOver(n int) { r.maxSize.Store(int64(n)) }

// Unblock forwards everything again.
func (r *UDPRelay) Unblock() { r.maxSize.Store(-1) }

// Rebind gives every client another source port toward the server, as a NAT
// does that forgot them.
func (r *UDPRelay) Rebind() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.clients {
		_ = c.Close()
	}
	clear(r.clients)
}

func (r *UDPRelay) passes(n int) bool {
	m := r.maxSize.Load()
	return m < 0 || int64(n) <= m
}

func (r *UDPRelay) close() {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	r.Rebind()
	_ = r.sock.Close()
}

func (r *UDPRelay) fromClients() {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := r.sock.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.seen.Add(1)
		if !r.passes(n) {
			continue
		}
		if up := r.upstream(from); up != nil {
			_, _ = up.Write(buf[:n])
		}
	}
}

// upstream is the socket the server sees client as.
func (r *UDPRelay) upstream(client *net.UDPAddr) *net.UDPConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	key := client.String()
	if up := r.clients[key]; up != nil {
		return up
	}
	up, err := net.DialUDP("udp4", nil, r.server)
	if err != nil {
		return nil
	}
	r.clients[key] = up
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := up.Read(buf)
			if err != nil {
				if opErr, ok := err.(*net.OpError); ok && !opErr.Timeout() && !isClosed(err) { //nolint:errorlint // what Read returns
					continue // the server's port is closed for now
				}
				return
			}
			if r.passes(n) {
				_, _ = r.sock.WriteToUDP(buf[:n], client)
			}
		}
	}()
	return up
}

func isClosed(err error) bool { return errors.Is(err, net.ErrClosed) }
