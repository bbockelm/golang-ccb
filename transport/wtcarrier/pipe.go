package wtcarrier

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/webtransport-go"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// Pipe is one WebTransport session and the QUIC connection under it. It is a
// carrier.StreamPipe.
type Pipe struct {
	sess   *webtransport.Session
	conn   *quic.Conn
	local  net.Addr
	remote net.Addr // the peer's address when the pipe was opened

	streams atomic.Int64
	once    sync.Once

	// broken is why this end gave up on the path, if it did.
	broken atomic.Pointer[pathError]

	health *health // the client's; nil at the server
	adm    *admitted
}

var (
	_ carrier.StreamPipe = (*Pipe)(nil)
	_ carrier.Authorizer = (*Pipe)(nil)
	_ wscarrier.Ticketed = (*Pipe)(nil)
)

// AcceptStream returns the next stream the peer opened.
func (p *Pipe) AcceptStream(ctx context.Context) (carrier.Stream, error) {
	st, err := p.sess.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return p.newStream(st), nil
}

// OpenStream opens a stream, waiting while the peer allows no more at once.
func (p *Pipe) OpenStream(ctx context.Context) (carrier.Stream, error) {
	st, err := p.sess.OpenStream()
	var full *quic.StreamLimitReachedError
	if errors.As(err, &full) {
		if st, err = p.sess.OpenStreamSync(ctx); err != nil && ctx.Err() != nil {
			return nil, fmt.Errorf("wtcarrier: the peer allows no more streams at once, and none ended in time (%d are open): %w",
				p.NumStreams(), err)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("wtcarrier: opening a stream: %w", p.explain(err))
	}
	// The stream exists for the peer once its header is sent, which the first
	// write does, an empty one too.
	if _, err := st.Write(nil); err != nil {
		st.CancelRead(codeClosed)
		st.CancelWrite(codeClosed)
		return nil, fmt.Errorf("wtcarrier: opening a stream: %w", p.explain(err))
	}
	return p.newStream(st), nil
}

// explain prefers the reason this end gave up on the path to the error a
// stream reports for it.
func (p *Pipe) explain(err error) error {
	if b := p.broken.Load(); b != nil {
		return b
	}
	return err
}

// NumStreams is the number of streams this end has not closed.
func (p *Pipe) NumStreams() int { return int(p.streams.Load()) }

// Done is closed when the session has ended.
func (p *Pipe) Done() <-chan struct{} { return p.sess.Context().Done() }

// Close ends the session, its streams and the connection.
func (p *Pipe) Close() error {
	p.closeWith(codeClosed, "")
	return nil
}

func (p *Pipe) closeWith(code webtransport.SessionErrorCode, msg string) {
	p.once.Do(func() {
		_ = p.sess.CloseWithError(code, msg)
		// The session is all the connection is for.
		_ = p.conn.CloseWithError(quic.ApplicationErrorCode(code), msg)
		if p.adm != nil {
			p.adm.closed()
		}
	})
}

// PathFailed reports whether a pipe that has closed was lost to its path:
// packets stopped arriving, or full-size ones did. A peer that closed it, or
// that restarted, is not that.
func (p *Pipe) PathFailed() error {
	if b := p.broken.Load(); b != nil {
		return b
	}
	select {
	case <-p.conn.Context().Done():
	default:
		return nil
	}
	return pathFailure(context.Cause(p.conn.Context()))
}

// pathFailure returns err if it is a connection lost to its path.
func pathFailure(err error) error {
	var idle *quic.IdleTimeoutError
	var netErr *net.OpError
	if errors.As(err, &idle) || errors.As(err, &netErr) {
		return &pathError{reason: "nothing arrives from the peer any more", err: err}
	}
	return nil
}

// pathError is a path that stopped carrying the connection.
type pathError struct {
	reason string
	err    error
}

func (e *pathError) Error() string {
	if e.err != nil {
		return e.reason + ": " + e.err.Error()
	}
	return e.reason
}
func (e *pathError) Unwrap() error { return e.err }

// Stats is a snapshot of the connection, for a log line.
func (p *Pipe) Stats() quic.ConnectionStats { return p.conn.ConnectionStats() }

// LocalAddr, RemoteAddr and the rest make a Pipe a net.Conn, which is how
// pipes are passed around. RemoteAddr is the address the pipe was opened
// from, which is what its limits are counted by, wherever the peer is now.
func (p *Pipe) LocalAddr() net.Addr              { return p.local }
func (p *Pipe) RemoteAddr() net.Addr             { return p.remote }
func (p *Pipe) Read([]byte) (int, error)         { return 0, errStreamsOnly }
func (p *Pipe) Write([]byte) (int, error)        { return 0, errStreamsOnly }
func (p *Pipe) SetDeadline(time.Time) error      { return errStreamsOnly }
func (p *Pipe) SetReadDeadline(time.Time) error  { return errStreamsOnly }
func (p *Pipe) SetWriteDeadline(time.Time) error { return errStreamsOnly }

// Ticket is the pipe's admission; see wscarrier.Ticketed.
func (p *Pipe) Ticket() wscarrier.Ticket {
	if p.adm == nil {
		return nil
	}
	return p.adm.ticket.Ticket()
}

// Authorized reports whether the peer presented a verified token, or has been
// authorized since. See carrier.Authorizer.
func (p *Pipe) Authorized() bool { return p.adm == nil || p.adm.isAuthorized() }

// Authorize lifts what the pipe is held to until its peer is authorized.
func (p *Pipe) Authorize() {
	if p.adm != nil {
		p.adm.authorize()
	}
}

func (p *Pipe) newStream(st *webtransport.Stream) *stream {
	p.streams.Add(1)
	return &stream{Stream: st, p: p}
}

// stream is a WebTransport stream with the Close of a connection.
type stream struct {
	*webtransport.Stream
	p    *Pipe
	once sync.Once

	// writing is held by Write and CloseWrite: the library allows no close
	// during a write.
	writing sync.Mutex
}

func (s *stream) StreamID() uint32     { return uint32(s.Stream.StreamID()) } //nolint:gosec // an identifier for logs and counts
func (s *stream) LocalAddr() net.Addr  { return s.p.LocalAddr() }
func (s *stream) RemoteAddr() net.Addr { return s.p.RemoteAddr() }

func (s *stream) Write(b []byte) (int, error) {
	s.writing.Lock()
	defer s.writing.Unlock()
	return s.Stream.Write(b)
}

// CloseWrite ends this side's sending, after what was written.
func (s *stream) CloseWrite() error {
	s.writing.Lock()
	defer s.writing.Unlock()
	return s.Stream.Close()
}

// Close ends both directions. What was written is still delivered, unless a
// Write is blocked: that one fails, and the peer sees the stream reset.
func (s *stream) Close() error {
	s.once.Do(func() {
		s.CancelRead(codeClosed)
		if s.writing.TryLock() {
			_ = s.Stream.Close()
			s.writing.Unlock()
		} else {
			s.CancelWrite(codeClosed)
		}
		s.p.streams.Add(-1)
	})
	return nil
}
