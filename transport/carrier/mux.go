// Package carrier layers yamux multiplexing over a single-pipe transport (fstun,
// or a future WebSocket carrier), turning "one byte pipe per inside CCB" into the
// many logical connections CCB tunneling needs: the persistent upstream
// registration plus one stream per proxied connection.
//
// The outside CCB uses MuxListener as an ordinary net.Listener (Accept yields
// yamux streams across all connected inside CCBs) and Serves its cedar command
// loop on it. The inside CCB holds one MuxDialer and calls Open per dialBroker;
// wire Open into cedar's ccb dialer hook.
package carrier

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	hashicorp "github.com/hashicorp/yamux"

	"github.com/bbockelm/golang-ccb/transport/carrier/internal/yamux"
)

// DefaultKeepalive is how often an idle carrier sends a yamux ping when no
// interval is configured. The ping is the only traffic a quiet carrier
// produces, so on this transport it is not a liveness feature -- it is what
// stops something on the path reclaiming the tunnel as idle.
//
// 20s rather than yamux's 30s default, for margin. squid itself is rarely the
// binding constraint (read_timeout defaults to 15 minutes and restarts on every
// read); what closes an idle tunnel is usually a NAT table or a load balancer in
// between, commonly at 60s. 20s leaves two pings inside a 60s window, so one
// delayed ping does not lose the tunnel, and the cost is a few bytes a minute.
//
// This does NOT make an aggressive 30s idle timeout safe: at 20s a single
// delayed ping already exhausts it. Size the interval at no more than a third
// of the shortest idle timeout on the path and set CCB_CARRIER_KEEPALIVE
// explicitly when something on it is tighter than about a minute.
const DefaultKeepalive = 20 * time.Second

// PingWait is how long a keepalive ping over a carrier with this keepalive
// interval waits for its answer before the session is declared dead (yamux's
// ConnectionWriteTimeout, as yamuxConfig sets it). A carrier that can delay
// bytes must keep any delay below it. keepalive <= 0 means DefaultKeepalive.
func PingWait(keepalive time.Duration) time.Duration {
	return yamuxConfig(keepalive).ConnectionWriteTimeout
}

// yamuxConfig returns a yamux config with logging silenced and the keepalive
// interval set. keepalive <= 0 uses DefaultKeepalive.
func yamuxConfig(keepalive time.Duration) *yamux.Config {
	c := yamux.DefaultConfig()
	c.LogOutput = io.Discard
	if keepalive <= 0 {
		keepalive = DefaultKeepalive
	}
	c.KeepAliveInterval = keepalive
	// yamux fails a write that cannot complete within ConnectionWriteTimeout,
	// and a keepalive ping is a write. A keepalive shorter than that timeout
	// would let a stalled link queue several pings before the first is declared
	// dead, so keep the timeout no longer than the interval.
	if c.ConnectionWriteTimeout > keepalive {
		c.ConnectionWriteTimeout = keepalive
	}
	return c
}

// DefaultFirstStreamTimeout bounds how long a newly accepted pipe may sit
// without opening a logical connection. A real inside broker registers the
// moment its pipe is up -- the pipe is established lazily, on the first dial --
// so this is invisible to legitimate traffic while bounding what an anonymous
// peer can park on the broker.
const DefaultFirstStreamTimeout = 60 * time.Second

// DefaultFirstBytesTimeout bounds how long a newly accepted pipe whose peer
// must still be authorized may go before the broker reads the first bytes of
// a command over it. A real inside broker opens its first stream, and starts
// CEDAR on it, within a round trip of getting its pipe.
const DefaultFirstBytesTimeout = 15 * time.Second

// DefaultUnauthorizedStreams is how many streams a pipe whose peer must still
// be authorized may hold open at once. Before its first command is
// authorized an inside broker holds its registration and, briefly, a
// carrier check or a first outbound connection.
const DefaultUnauthorizedStreams = 4

// A stream refused over the cap is closed and then drained, so what its peer
// sends does not stay buffered, until its peer closes it too -- which a CEDAR
// client does as soon as it reads the close, a round trip later. A pipe not
// yet authorized whose peer sends more than overrunBytes on one refused
// stream is closed (PipeHooks.Overrun). While maxRefusedDraining refused
// streams are being drained the pipe accepts no more streams: new ones wait
// in yamux's accept backlog, which resets those past it, until some of the
// refused are closed or the pipe is authorized. A burst never closes the
// pipe. Since reaching maxRefusedDraining only pauses accepting, it need not
// be large: 256 refused streams being drained cost a pipe about 5 MiB.
const (
	overrunBytes       = 64 << 10
	maxRefusedDraining = 256
)

// PipeHooks observe the lifetime of individual pipes behind a MuxListener.
// One pipe is one carrier: a consumer that must tell a target reached over pipe
// A from one reached over pipe B registers here and reads each stream's pipe id
// with PipeIDOf.
type PipeHooks struct {
	Open  func(pipeID uint64)
	Close func(pipeID uint64)
	// Silent, if set, is called for a pipe the first-bytes deadline is about
	// to close (WithFirstBytesTimeout), before it is closed.
	Silent func(pipe net.Conn)
	// Overrun, if set, is called for a pipe not yet authorized that sent
	// data on a stream the broker refused for being over its cap
	// (WithUnauthorizedStreams) well past what a CEDAR client sends before
	// it reads the refusal, before the pipe is closed.
	Overrun func(pipe net.Conn)
	// Expired, if set, is called for a pipe one of the listener's own
	// deadlines -- the probation (WithFirstStreamTimeout) or the first-bytes
	// deadline (WithFirstBytesTimeout) -- is about to close, before it is
	// closed: the broker closed it, not its peer.
	Expired func(pipe net.Conn)
}

// pipeConn is a stream tagged with the pipe it arrived on.
//
// It must forward CloseWrite. A relay probes for that method, and an embedded
// net.Conn does not expose it, so a wrapper that forgets leaves every spliced
// bulk transfer looking truncated while control traffic still works -- see
// halfCloseStream. The same goes for Reset.
type pipeConn struct {
	net.Conn
	pipeID uint64
	id     uint32 // the yamux stream's ID
	state  *pipeState
	// readTried is set once something has read from the stream.
	readTried atomic.Bool
	closeOnce sync.Once
}

// Read notes the first bytes read from any stream of the pipe, which ends
// the pipe's first-bytes deadline.
func (c *pipeConn) Read(p []byte) (int, error) {
	if c.state.awaitingBytes() {
		c.readTried.Store(true)
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.state.started()
		if m := c.state.meter; m != nil {
			m.consumed(c.id, n)
		}
	}
	return n, err
}

// Close ends the pipe's first-bytes deadline when the stream is closed
// before anything read from it: the broker turned the stream away unread
// (an admission limit, say), which is not the peer's silence.
func (c *pipeConn) Close() error {
	if !c.readTried.Load() {
		c.state.started()
	}
	c.closeOnce.Do(func() { c.state.open.Add(-1) })
	err := c.Conn.Close()
	if m := c.state.meter; m != nil {
		m.closedLocally(c.id)
	}
	return err
}

// Authorizer is a carrier pipe whose peer is not trusted until something over
// it is authorized. A transport whose pipes implement it starts them with
// small limits and lifts them in Authorize.
type Authorizer interface {
	// Authorized reports whether the peer was authorized when the pipe was
	// admitted -- by a verified token, say -- so there is nothing to wait for.
	Authorized() bool
	// Authorize is called once, when a command over the pipe is authorized.
	Authorize()
}

// pipeState is what a pipe's streams share: the pipe, and what happens once
// its peer is authorized.
type pipeState struct {
	pipe   net.Conn
	once   sync.Once
	onAuth func() // set before the pipe's first stream is handed out

	// The first-bytes deadline: firstBytes is one of the fb* states, and
	// fbTimer (set before the first stream is handed out) closes the pipe.
	firstBytes atomic.Int32
	fbStop     func() bool

	// authorized is set once a command over the pipe is authorized; open
	// counts the streams handed out and not yet closed by the broker.
	authorized atomic.Bool
	open       atomic.Int32
	// authorizedCh is closed when the pipe is authorized.
	authorizedCh chan struct{}

	// meter counts what yamux holds for the pipe until it is authorized;
	// nil when nothing is counted (WithPreAuthBudget).
	meter *meter
}

const (
	fbWaiting int32 = iota // the deadline is running
	fbStarted              // bytes arrived, or the deadline does not apply
	fbExpired              // the deadline closed the pipe
)

func (p *pipeState) awaitingBytes() bool { return p.firstBytes.Load() == fbWaiting }

// started ends the first-bytes deadline, if it is running.
func (p *pipeState) started() {
	if p.firstBytes.CompareAndSwap(fbWaiting, fbStarted) && p.fbStop != nil {
		p.fbStop()
	}
}

func (p *pipeState) authorize() {
	p.started()
	p.authorized.Store(true)
	p.once.Do(func() {
		if p.meter != nil {
			p.meter.stop()
		}
		if p.authorizedCh != nil {
			close(p.authorizedCh)
		}
		if p.onAuth != nil {
			p.onAuth()
		}
		if a, ok := p.pipe.(Authorizer); ok {
			a.Authorize()
		}
	})
}

// AuthorizePipe records that a command over the stream c was authorized,
// lifting the limits its pipe started with and ending the pipe's probation.
// It reports whether c came from a MuxListener; calling it again for the same
// pipe does nothing.
func AuthorizePipe(c net.Conn) bool {
	pc, ok := c.(*pipeConn)
	if !ok {
		return false
	}
	pc.state.authorize()
	return true
}

func (c *pipeConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return fmt.Errorf("carrier: %T cannot half-close", c.Conn)
}

// Reset ends the stream both ways at once, and its peer's reads and writes
// fail where Close would let the peer take what it has for all there is.
func (c *pipeConn) Reset() {
	if !c.readTried.Load() {
		c.state.started()
	}
	c.closeOnce.Do(func() { c.state.open.Add(-1) })
	if st, ok := c.Conn.(*yamux.Stream); ok {
		st.Reset()
	} else {
		_ = c.Conn.Close()
	}
	if m := c.state.meter; m != nil {
		m.closedLocally(c.id)
	}
}

// Gone returns a channel that is closed when the stream has been reset, by
// either end, or its carrier has ended, whether or not anything is using it.
func (c *pipeConn) Gone() <-chan struct{} {
	if st, ok := c.Conn.(*yamux.Stream); ok {
		return st.Gone()
	}
	return nil
}

// Settle waits, after Reset, until the peer has had time to see it.
func (c *pipeConn) Settle() {
	if st, ok := c.Conn.(*yamux.Stream); ok {
		st.Settle()
	}
}

// Background marks c, if it is a stream of a carrier, as one that must not get
// in the way of the others: it sends when they have nothing to, and no more
// than delays them little. A background stream may have more on its way to this
// end than others, so that it is not slow when it has the carrier to itself,
// and once closed for writing it stays open until the peer ends it or Close is
// called. Each end marks its own.
func Background(c net.Conn) {
	if pc, ok := c.(*pipeConn); ok {
		c = pc.Conn
	}
	if st, ok := c.(*yamux.Stream); ok {
		st.SetBackground()
	}
}

// PipeOf returns the carrier pipe a connection arrived on, for a connection
// that came from a MuxListener: the net.Conn its inner listener accepted.
func PipeOf(c net.Conn) (net.Conn, bool) {
	pc, ok := c.(*pipeConn)
	if !ok {
		return nil, false
	}
	return pc.state.pipe, true
}

// PipeIDOf reports the pipe a connection arrived on, for a connection that came
// from a MuxListener. Pipe ids are unique for the life of that listener.
func PipeIDOf(c net.Conn) (uint64, bool) {
	pc, ok := c.(*pipeConn)
	if !ok {
		return 0, false
	}
	return pc.pipeID, true
}

// MuxOption adjusts a MuxListener.
type MuxOption func(*MuxListener)

// WithPipeHooks reports each pipe as it opens and closes. A consumer that keys
// state on the carrier uses this for its lifetime; Close runs exactly once per
// pipe that Open ran for.
func WithPipeHooks(h PipeHooks) MuxOption {
	return func(l *MuxListener) { l.hooks = h }
}

// WithFirstStreamTimeout sets the pipe probation: a pipe is closed unless,
// within d, it opens a stream -- or, for a pipe that is an Authorizer not
// already authorized, unless a command over it is authorized (AuthorizePipe).
// Zero or negative disables the check; unset means DefaultFirstStreamTimeout.
func WithFirstStreamTimeout(d time.Duration) MuxOption {
	return func(l *MuxListener) { l.firstStream = d }
}

// WithFirstBytesTimeout closes a pipe whose peer must still be authorized (an
// Authorizer not authorized on arrival) unless, within d, the broker reads the
// first bytes of a stream over it. A stream the broker closes before reading
// from it, and the pipe's authorization, also end the deadline. PipeHooks.Silent
// is told of each pipe it closes. Zero or negative disables it, which is the
// default.
func WithFirstBytesTimeout(d time.Duration) MuxOption {
	return func(l *MuxListener) { l.firstBytes = d }
}

// WithUnauthorizedStreams caps the streams a pipe whose peer must still be
// authorized (an Authorizer not authorized on arrival) may hold open at
// once: a stream past the cap is closed as it is accepted, not queued. A pipe
// not yet authorized that keeps sending on a refused stream is closed
// (PipeHooks.Overrun). The cap lifts when the pipe is authorized. Zero or negative is no cap; unset means
// DefaultUnauthorizedStreams.
func WithUnauthorizedStreams(n int) MuxOption {
	return func(l *MuxListener) { l.unauthStreams = n }
}

// MuxListener accepts pipes from an inner carrier listener, runs a yamux server
// over each, and presents every accepted stream (from any pipe) as a net.Conn.
// It implements net.Listener.
type MuxListener struct {
	inner       net.Listener
	streams     chan net.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	firstStream time.Duration
	firstBytes  time.Duration
	// unauthStreams caps the open streams of a pipe not yet authorized.
	unauthStreams int
	// refused, if set, is told of each stream refused over the cap, and
	// maxDraining is maxRefusedDraining. For tests.
	refused     func()
	maxDraining int32
	// afterFunc starts the first-bytes timer: time.AfterFunc, except in tests.
	afterFunc func(d time.Duration, f func()) (stop func() bool)
	hooks     PipeHooks
	// budget counts what yamux holds for a pipe not yet authorized.
	budget   func(pipe net.Conn) Budget
	nextPipe atomic.Uint64

	wg        sync.WaitGroup
	closeOnce sync.Once
}

// NewMuxListener starts serving yamux sessions over inner. It takes ownership of
// inner, and of the pipes it accepts, and closes them on Close.
func NewMuxListener(inner net.Listener, opts ...MuxOption) *MuxListener {
	ctx, cancel := context.WithCancel(context.Background())
	l := &MuxListener{
		inner:         inner,
		streams:       make(chan net.Conn),
		ctx:           ctx,
		cancel:        cancel,
		firstStream:   DefaultFirstStreamTimeout,
		unauthStreams: DefaultUnauthorizedStreams,
		maxDraining:   maxRefusedDraining,
		afterFunc: func(d time.Duration, f func()) func() bool {
			return time.AfterFunc(d, f).Stop
		},
	}
	for _, o := range opts {
		o(l)
	}
	l.wg.Add(1)
	go l.acceptPipes()
	return l
}

func (l *MuxListener) acceptPipes() {
	defer l.wg.Done()
	for {
		pipe, err := l.inner.Accept()
		if err != nil {
			return // inner closed or fatal
		}
		if sp, ok := pipe.(StreamPipe); ok {
			l.wg.Add(1)
			go l.acceptStreams(pipeSession{sp}, pipe, l.nextPipe.Add(1), nil)
			continue
		}
		// yamux reads through the meter while the pipe's peer must still
		// be authorized.
		var m *meter
		conn := pipe
		if l.budget != nil && mustAuthorize(pipe) {
			if b := l.budget(pipe); b != nil {
				m = newMeter(pipe, b, yamuxConfig(0).AcceptBacklog)
				conn = m
			}
		}
		sess, err := yamux.Server(conn, yamuxConfig(0))
		if err != nil {
			_ = pipe.Close()
			continue
		}
		l.wg.Add(1)
		go l.acceptStreams(yamuxSession{sess}, pipe, l.nextPipe.Add(1), m)
	}
}

func (l *MuxListener) acceptStreams(sess session, pipe net.Conn, pipeID uint64, m *meter) {
	defer l.wg.Done()
	defer sess.Close()
	// The listener's Close ends the session, which nothing else would.
	defer context.AfterFunc(l.ctx, func() { _ = sess.Close() })()
	if l.hooks.Open != nil {
		l.hooks.Open(pipeID)
	}
	if l.hooks.Close != nil {
		defer l.hooks.Close(pipeID)
	}
	// Probation: a pipe that never opens a stream is dropped, and so is one
	// whose peer must be authorized and is not, in time. Stopping the timer
	// leaves an established carrier untouched.
	state := &pipeState{pipe: pipe, authorizedCh: make(chan struct{}), meter: m}
	mustAuthorize := mustAuthorize(pipe)
	limited := mustAuthorize && l.unauthStreams > 0
	refused := &refusedStreams{l: l, sess: sess, pipe: pipe, state: state, room: make(chan struct{}, 1)}
	var probation *time.Timer
	if l.firstStream > 0 {
		probation = time.AfterFunc(l.firstStream, func() {
			if l.hooks.Expired != nil {
				l.hooks.Expired(pipe)
			}
			_ = sess.Close()
		})
		defer probation.Stop()
		state.onAuth = func() { probation.Stop() }
	}
	state.firstBytes.Store(fbStarted)
	if mustAuthorize && l.firstBytes > 0 {
		state.firstBytes.Store(fbWaiting)
		state.fbStop = l.afterFunc(l.firstBytes, func() {
			if !state.firstBytes.CompareAndSwap(fbWaiting, fbExpired) {
				return
			}
			if l.hooks.Silent != nil {
				l.hooks.Silent(pipe)
			}
			if l.hooks.Expired != nil {
				l.hooks.Expired(pipe)
			}
			_ = sess.Close()
		})
		defer state.fbStop()
	}
	for {
		if limited && !refused.waitForRoom() {
			return
		}
		raw, err := sess.AcceptStream()
		if err != nil {
			return // session died
		}
		if m != nil {
			m.accepted(raw.StreamID())
		}
		if limited && !state.authorized.Load() && int(state.open.Load()) >= l.unauthStreams {
			// Over the cap: closed, not queued.
			refused.refuse(raw)
			continue
		}
		state.open.Add(1)
		st := net.Conn(&pipeConn{Conn: raw, pipeID: pipeID, id: raw.StreamID(), state: state})
		if probation != nil && !mustAuthorize {
			probation.Stop()
		}
		if limited && !state.authorized.Load() {
			// Hand it on without waiting, so this loop keeps draining
			// yamux's backlog and refusing what is over the cap. Once the
			// pipe is authorized, streams are handed on in order again.
			l.wg.Add(1)
			go func() {
				defer l.wg.Done()
				l.handOff(st)
			}()
			continue
		}
		if !l.handOff(st) {
			return
		}
	}
}

// meteredReader releases what is read from a stream to its pipe's meter.
type meteredReader struct {
	r  io.Reader
	m  *meter
	id uint32
}

func (r *meteredReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.m.consumed(r.id, n)
	return n, err
}

// refusedStreams are the streams a pipe not yet authorized opened over its
// cap: each is closed and drained until its peer closes it too.
type refusedStreams struct {
	l        *MuxListener
	sess     session
	pipe     net.Conn
	state    *pipeState
	draining atomic.Int32
	room     chan struct{} // a drain ended
	overrun  sync.Once
}

func (r *refusedStreams) refuse(raw Stream) {
	_ = raw.Close()
	if m := r.state.meter; m != nil {
		m.closedLocally(raw.StreamID())
	}
	if r.l.refused != nil {
		r.l.refused()
	}
	r.draining.Add(1)
	r.l.wg.Add(1)
	go r.drain(raw)
}

func (r *refusedStreams) drain(raw Stream) {
	defer r.l.wg.Done()
	defer func() {
		r.draining.Add(-1)
		select {
		case r.room <- struct{}{}:
		default:
		}
	}()
	// What is drained is no longer held: the meter is told as it goes.
	var drained io.Reader = raw
	if m := r.state.meter; m != nil {
		drained = &meteredReader{r: raw, m: m, id: raw.StreamID()}
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(drained, overrunBytes+1))
	if n <= overrunBytes {
		return
	}
	if r.state.authorized.Load() {
		// Authorized since: what it sends is no longer limited.
		_, _ = io.Copy(io.Discard, drained)
		return
	}
	r.overrun.Do(func() {
		if r.l.hooks.Overrun != nil {
			r.l.hooks.Overrun(r.pipe)
		}
		_ = r.sess.Close()
	})
}

// waitForRoom holds the accept loop while too many refused streams are being
// drained, until one ends, the pipe is authorized, or it closes, which it
// reports as false.
func (r *refusedStreams) waitForRoom() bool {
	for !r.state.authorized.Load() && r.draining.Load() >= r.l.maxDraining {
		select {
		case <-r.room:
		case <-r.state.authorizedCh:
		case <-r.sess.CloseChan():
			return false
		}
	}
	return true
}

// handOff gives st to Accept, reporting false (having closed st) when the
// listener closes first.
func (l *MuxListener) handOff(st net.Conn) bool {
	select {
	case l.streams <- st:
		return true
	case <-l.ctx.Done():
		_ = st.Close()
		return false
	}
}

// mustAuthorize reports whether pipe's peer is to be authorized by a command
// over it: an Authorizer not authorized on arrival.
func mustAuthorize(pipe net.Conn) bool {
	a, ok := pipe.(Authorizer)
	return ok && !a.Authorized()
}

// Accept returns the next yamux stream from any connected inside CCB.
func (l *MuxListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.streams:
		return c, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

// Close stops accepting, and closes every pipe and the streams over it.
func (l *MuxListener) Close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		_ = l.inner.Close()
	})
	return nil
}

func (l *MuxListener) Addr() net.Addr { return l.inner.Addr() }

// MuxDialer holds one yamux client session over a single carrier pipe, or the
// pipe itself when it is a StreamPipe. Each Open yields a fresh logical
// connection (a stream) to the outside CCB.
type MuxDialer struct {
	pipe net.Conn
	sess session
}

// NewMuxDialer wraps an already-established carrier pipe in a yamux client. It
// takes ownership of pipe and closes it on Close.
func NewMuxDialer(pipe net.Conn) (*MuxDialer, error) {
	return NewMuxDialerKeepalive(pipe, 0)
}

// NewMuxDialerKeepalive is NewMuxDialer with an explicit keepalive interval;
// 0 uses DefaultKeepalive. A StreamPipe keeps itself alive, and keepalive is
// not used.
func NewMuxDialerKeepalive(pipe net.Conn, keepalive time.Duration) (*MuxDialer, error) {
	if sp, ok := pipe.(StreamPipe); ok {
		return &MuxDialer{pipe: pipe, sess: pipeSession{sp}}, nil
	}
	sess, err := yamux.Client(pipe, yamuxConfig(keepalive))
	if err != nil {
		return nil, err
	}
	return &MuxDialer{pipe: pipe, sess: yamuxSession{sess}}, nil
}

// Open starts a new logical connection over the shared pipe. The ctx bounds only
// the stream-open handshake; the returned conn outlives it.
func (d *MuxDialer) Open(ctx context.Context) (net.Conn, error) {
	if ps, ok := d.sess.(pipeSession); ok {
		return ps.OpenStream(ctx)
	}
	type res struct {
		st  net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		st, err := d.sess.OpenStream(ctx)
		if err != nil {
			ch <- res{nil, err}
			return
		}
		ch <- res{st, nil}
	}()
	select {
	case r := <-ch:
		return r.st, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// NumStreams reports the number of currently-open logical connections.
func (d *MuxDialer) NumStreams() int { return d.sess.NumStreams() }

// Closed reports whether the underlying session has gone away.
func (d *MuxDialer) Closed() bool { return d.sess.IsClosed() }

func (d *MuxDialer) Close() error { return d.sess.Close() }

// halfCloseStream gives a stream of hashicorp's yamux the CloseWrite a relay
// needs. This package's own streams have one.
//
// yamux has no CloseWrite method, so a relay that probes for one finds nothing
// and cannot tell its peer that the sender has finished. The peer then waits
// for data that will never arrive, the relay's drain grace expires, and a
// transfer that had completed is torn down and looks truncated -- on a carrier,
// every time, which is why control traffic survives it and bulk transfers do
// not.
//
// yamux's Close IS a half-close on an established stream: it sends a FIN and
// prohibits further local writes while leaving reads working. Its own Read
// says so -- "LocalClose only prohibits further local writes. Handle reads
// normally." A stream whose peer has already closed goes fully closed instead,
// which is also right: there is nothing left to read.
type halfCloseStream struct{ *hashicorp.Stream }

// CloseWrite ends this side's sending without disturbing what is still
// arriving the other way.
//
// Close here is the embedded yamux stream's, not this type's -- halfCloseStream
// declares no Close of its own, so there is no recursion.
func (s halfCloseStream) CloseWrite() error { return s.Close() }

// WithHalfClose gives a yamux stream the CloseWrite a relay needs. Anything
// that splices onto a yamux stream must use it -- see halfCloseStream for what
// goes wrong without it, which is silent truncation of bulk transfers only.
func WithHalfClose(s *hashicorp.Stream) net.Conn { return halfCloseStream{Stream: s} }
