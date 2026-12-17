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
	// done is closed when the session ends, and before its streams fail when
	// this end ends it.
	done     chan struct{}
	doneOnce sync.Once

	// broken is why this end gave up on the path, if it did.
	broken atomic.Pointer[pathError]

	adm *admitted // the server's; nil at the client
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
		return nil, p.ended(err)
	}
	// The stream exists for the peer once its header is sent, which the first
	// write does, an empty one too.
	if _, err := st.Write(nil); err != nil {
		st.CancelRead(codeClosed)
		st.CancelWrite(codeClosed)
		return nil, p.ended(err)
	}
	return p.newStream(st), nil
}

// ended closes the pipe after err, which says that its session is over, and
// returns the reason for a caller. A stream can learn of the end before the
// session's context does, and the caller is to find the pipe closed.
func (p *Pipe) ended(err error) error {
	_ = p.Close()
	if b := p.broken.Load(); b != nil {
		err = b
	}
	return fmt.Errorf("wtcarrier: the session has ended: %w", err)
}

// NumStreams is the number of streams this end has not closed.
func (p *Pipe) NumStreams() int { return int(p.streams.Load()) }

// Done is closed when the session has ended.
func (p *Pipe) Done() <-chan struct{} { return p.done }

func newPipe(sess *webtransport.Session, conn *quic.Conn, local, remote net.Addr, adm *admitted) *Pipe {
	p := &Pipe{sess: sess, conn: conn, local: local, remote: remote, adm: adm, done: make(chan struct{})}
	context.AfterFunc(sess.Context(), p.markDone)
	return p
}

func (p *Pipe) markDone() { p.doneOnce.Do(func() { close(p.done) }) }

// Close ends the session, its streams and the connection.
func (p *Pipe) Close() error {
	p.closeWith(codeClosed, "")
	return nil
}

func (p *Pipe) closeWith(code webtransport.SessionErrorCode, msg string) {
	p.once.Do(func() {
		p.markDone()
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

// Abort resets both directions; see carrier.Aborter.
func (s *stream) Abort() {
	s.once.Do(func() {
		s.CancelRead(codeAborted)
		s.CancelWrite(codeAborted)
		s.p.streams.Add(-1)
	})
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
