package carrier

import (
	"context"
	"net"

	"github.com/bbockelm/golang-ccb/transport/carrier/internal/yamux"
)

// StreamPipe is a pipe whose transport carries many streams of its own, as
// QUIC does. MuxListener and MuxDialer use those streams as the logical
// connections and run no yamux over the pipe; everything else about the pipe
// -- its probation, its first-bytes deadline, the cap on streams before its
// peer is authorized, its hooks -- is as for any other. Its Read and Write are
// never called.
type StreamPipe interface {
	net.Conn
	// AcceptStream returns the next stream the peer opened.
	AcceptStream(ctx context.Context) (Stream, error)
	// OpenStream opens a stream, waiting until ctx ends while the peer allows
	// no more at once. The peer sees the stream without waiting for data.
	OpenStream(ctx context.Context) (Stream, error)
	// NumStreams is the number of streams open in either direction.
	NumStreams() int
	// Done is closed when the pipe has closed, for whatever reason.
	Done() <-chan struct{}
}

// Stream is one logical connection of a StreamPipe. Close ends both
// directions, and what was written before it is still delivered; CloseWrite
// ends this side's sending only.
type Stream interface {
	net.Conn
	CloseWrite() error
	StreamID() uint32
}

// Aborter is a connection that can be ended as broken rather than finished.
// Abort fails whatever is blocked on it at either end, and the peer's reads
// fail with an error that is not io.EOF, even if not everything written before
// has arrived.
type Aborter interface{ Abort() }

// AborterOf returns the Aborter behind c, which may have come from a
// MuxListener, or nil if it has none, as yamux's streams do not.
func AborterOf(c net.Conn) Aborter {
	if pc, ok := c.(*pipeConn); ok {
		c = pc.Conn
	}
	a, _ := c.(Aborter)
	return a
}

// session is what MuxListener and MuxDialer need of the thing that carries a
// pipe's streams: yamux, or the pipe itself.
type session interface {
	AcceptStream() (Stream, error)
	OpenStream(ctx context.Context) (Stream, error)
	NumStreams() int
	IsClosed() bool
	CloseChan() <-chan struct{}
	Close() error
}

// yamuxSession is yamux over a byte pipe. OpenStream does not heed ctx. Its
// streams have their own CloseWrite and Reset.
type yamuxSession struct{ *yamux.Session }

func (s yamuxSession) AcceptStream() (Stream, error) {
	st, err := s.Session.AcceptStream()
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (s yamuxSession) OpenStream(context.Context) (Stream, error) {
	st, err := s.Session.OpenStream()
	if err != nil {
		return nil, err
	}
	return st, nil
}

// pipeSession is a StreamPipe's own streams.
type pipeSession struct{ p StreamPipe }

func (s pipeSession) AcceptStream() (Stream, error) {
	return s.p.AcceptStream(context.Background())
}

func (s pipeSession) OpenStream(ctx context.Context) (Stream, error) { return s.p.OpenStream(ctx) }
func (s pipeSession) NumStreams() int                                { return s.p.NumStreams() }
func (s pipeSession) CloseChan() <-chan struct{}                     { return s.p.Done() }
func (s pipeSession) Close() error                                   { return s.p.Close() }

func (s pipeSession) IsClosed() bool {
	select {
	case <-s.p.Done():
		return true
	default:
		return false
	}
}
