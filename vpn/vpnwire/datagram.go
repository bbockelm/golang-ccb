package vpnwire

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// Datagrams cross a stream as their length, two bytes in network order, and
// their bytes.

// MaxDatagram is the largest datagram a frame can hold.
const MaxDatagram = 1<<16 - 1

// How long a datagram stream lasts with nothing crossing it: less until
// datagrams have crossed both ways.
const (
	datagramIdle     = 2 * time.Minute
	datagramOpenIdle = 30 * time.Second
)

// datagramStream presents a connected datagram socket as a stream of frames,
// so that a relay between two streams carries datagrams. A datagram is read
// from the socket only when the stream's reader wants more, so a slow stream
// leaves the rest to the socket's own buffer, which drops what it cannot hold.
type datagramStream struct {
	net.Conn

	read  []byte // the frame being read, and what is left of it
	left  []byte
	write []byte // the start of a frame not yet all written

	in, out atomic.Bool // datagrams have crossed this way
}

// NewDatagramStream wraps c, a connected datagram socket. The stream ends when
// nothing has crossed it for a while.
func NewDatagramStream(c net.Conn) net.Conn {
	s := &datagramStream{Conn: c, read: make([]byte, 2+MaxDatagram)}
	s.active()
	return s
}

func (s *datagramStream) active() {
	idle := datagramOpenIdle
	if s.in.Load() && s.out.Load() {
		idle = datagramIdle
	}
	_ = s.SetReadDeadline(time.Now().Add(idle))
}

func (s *datagramStream) Read(p []byte) (int, error) {
	if len(s.left) == 0 {
		n, err := s.Conn.Read(s.read[2:])
		if err != nil {
			// Idle, closed, or the far port is closed: the flow is over.
			return 0, io.EOF
		}
		binary.BigEndian.PutUint16(s.read, uint16(n))
		s.left = s.read[:2+n]
		s.in.Store(true)
		s.active()
	}
	n := copy(p, s.left)
	s.left = s.left[n:]
	return n, nil
}

// Write sends each datagram p completes. One the socket refuses is lost, as
// datagrams may be.
func (s *datagramStream) Write(p []byte) (int, error) {
	s.write = append(s.write, p...)
	rest := s.write
	for len(rest) >= 2 {
		n := 2 + int(binary.BigEndian.Uint16(rest))
		if len(rest) < n {
			break
		}
		if _, err := s.Conn.Write(rest[2:n]); errors.Is(err, net.ErrClosed) {
			return 0, err
		}
		rest = rest[n:]
		s.out.Store(true)
		s.active()
	}
	s.write = append(s.write[:0], rest...)
	return len(p), nil
}

// CloseWrite ends the flow: a datagram socket has no half to close.
func (s *datagramStream) CloseWrite() error { return s.Close() }
