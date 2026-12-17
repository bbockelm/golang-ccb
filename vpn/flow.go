//go:build unix

package vpn

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// The job's end of a flow, and what a flow may hold in memory.

const (
	// flowBuffer is what one TCP connection may hold in the stack in each
	// direction. The job's kernel is the only other end, a few microseconds
	// away, so it need hold only what the relay is slow to take.
	flowBuffer = 128 << 10

	// flowMemory is what a flow counts for against Config.MaxMemory: the two
	// buffers, the relay's, and what the carrier holds of a stream that nobody
	// reads, with room for what it takes to keep track of them.
	flowMemory = 768 << 10

	// Each write is kept apart in the stack, at a cost of about a KiB, until
	// the job takes it. So the buffer holds about this many of them, however
	// short, and never less than minSendBuffer bytes.
	maxQueuedWrites = 256
	minSendBuffer   = 512

	// drainTime is how long the job may take for what is left in the stack
	// once a connection has ended. The connection counts as open meanwhile.
	drainTime = 5 * time.Minute

	// A UDP flow holds this many datagrams, and bytes of them, that the relay
	// has not taken. It loses those that come when it is full.
	maxQueuedDatagrams     = 64
	maxQueuedDatagramBytes = 128 << 10
)

// tcpConn is the job's end of a TCP connection.
type tcpConn struct {
	*gonet.TCPConn
	ep tcpip.Endpoint

	gone     chan struct{}
	goneOnce sync.Once

	// average is the recent length of a write, times 8. Only Write uses it.
	average int
}

func newTCPConn(wq *waiter.Queue, ep tcpip.Endpoint) *tcpConn {
	c := &tcpConn{TCPConn: gonet.NewTCPConn(wq, ep), ep: ep, gone: make(chan struct{}), average: 8 * maxQueuedWrites}
	ep.SocketOptions().SetSendBufferSize(flowBuffer, true) // and leave it there
	e := waiter.NewFunctionEntry(waiter.EventHUp|waiter.EventErr, func(waiter.EventMask) { c.noteFailure() })
	wq.EventRegister(&e)
	c.noteFailure()
	return c
}

func (c *tcpConn) state() tcp.EndpointState { return tcp.EndpointState(c.ep.State()) }

// noteFailure closes gone if the connection was reset. One that has ended is
// not gone: what the job sent may still be to be read.
func (c *tcpConn) noteFailure() {
	if c.state() == tcp.StateError {
		c.goneOnce.Do(func() { close(c.gone) })
	}
}

// Gone returns a channel that is closed when the connection has been reset, by
// either end.
func (c *tcpConn) Gone() <-chan struct{} { return c.gone }

// Reset ends the connection, and tells the job that it was cut short.
func (c *tcpConn) Reset() { c.ep.Abort() }

func (c *tcpConn) Write(p []byte) (int, error) {
	c.average += len(p) - c.average/8
	size := min(max(c.average/8*maxQueuedWrites, minSendBuffer), flowBuffer)
	c.ep.SocketOptions().SetSendBufferSize(int64(size), false)
	return c.TCPConn.Write(p)
}

// drain waits, once the connection has been closed, until the stack holds
// nothing of it, and resets it if that takes too long or ctx ends.
func (c *tcpConn) drain(ctx context.Context) {
	timeout := time.NewTimer(drainTime)
	defer timeout.Stop()
	for wait := time.Millisecond; ; wait = min(2*wait, 250*time.Millisecond) {
		switch c.state() {
		case tcp.StateClose, tcp.StateError, tcp.StateTimeWait:
			return
		}
		select {
		case <-time.After(wait):
		case <-timeout.C:
			c.Reset()
			return
		case <-ctx.Done():
			c.Reset()
			return
		}
	}
}

// udpConn is the job's end of a UDP flow. It takes datagrams from the stack as
// they come: the stack bounds the bytes it keeps of a flow but not how many
// datagrams those are.
type udpConn struct {
	net.Conn

	mu       sync.Mutex
	queue    [][]byte
	queued   int // bytes
	err      error
	deadline time.Time
	change   chan struct{} // closed, and replaced, when any of these changes
}

func newUDPConn(c net.Conn) *udpConn {
	u := &udpConn{Conn: c, change: make(chan struct{})}
	go u.take()
	return u
}

func (u *udpConn) changedLocked() {
	close(u.change)
	u.change = make(chan struct{})
}

func (u *udpConn) take() {
	buf := make([]byte, 1<<16)
	for {
		n, err := u.Conn.Read(buf)
		u.mu.Lock()
		switch {
		case err != nil:
			u.err = err
		case len(u.queue) >= maxQueuedDatagrams || u.queued+n > maxQueuedDatagramBytes:
			u.mu.Unlock()
			continue
		default:
			u.queue = append(u.queue, append([]byte(nil), buf[:n]...))
			u.queued += n
		}
		u.changedLocked()
		u.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (u *udpConn) Read(p []byte) (int, error) {
	for {
		u.mu.Lock()
		if len(u.queue) > 0 {
			d := u.queue[0]
			u.queue[0] = nil
			u.queue = u.queue[1:]
			u.queued -= len(d)
			u.mu.Unlock()
			return copy(p, d), nil
		}
		err, deadline, change := u.err, u.deadline, u.change
		u.mu.Unlock()
		if err != nil {
			return 0, err
		}
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			left := time.Until(deadline)
			if left <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(left)
			timeout = timer.C
			select {
			case <-change:
			case <-timeout:
			}
			timer.Stop()
			continue
		}
		<-change
	}
}

func (u *udpConn) SetReadDeadline(t time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.deadline = t
	u.changedLocked()
	return nil
}

func (u *udpConn) SetDeadline(t time.Time) error {
	_ = u.SetReadDeadline(t)
	return u.SetWriteDeadline(t)
}

// memory is what the flows of all sessions may hold together.
type memory struct {
	mu       sync.Mutex
	max      int64
	used     int64
	sessions int64
}

// take counts a flow of a session that has flows of them already. Past half of
// the memory a session gets no more than an equal part of it, so that a few
// busy ones leave room for the others.
func (m *memory) take(flows int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.used+flowMemory > m.max {
		return false
	}
	if m.used+flowMemory > m.max/2 && (flows+1)*flowMemory > m.max/max(m.sessions, 1) {
		return false
	}
	m.used += flowMemory
	return true
}

func (m *memory) give() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.used -= flowMemory
}

func (m *memory) session(n int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions += n
}
