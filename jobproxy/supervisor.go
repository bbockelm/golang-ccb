package jobproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/bbockelm/golang-ccb/internal/seldom"
)

// Handler is what the broker does for the child's requests. Its methods are
// called concurrently.
type Handler interface {
	// Check reports whether secret is a registered credential.
	Check(secret []byte) Code
	// Owner returns the user id of the account that registered secret, or
	// false if it is not registered.
	Owner(secret []byte) (uid int, ok bool)
	// Connect checks r's credential and limits, and reaches its destination.
	// With CodeOK it returns the far end, to be relayed or abandoned.
	Connect(ctx context.Context, r Request) (Pending, Code)
}

// Pending is a destination reached for a client the child has not yet handed
// over.
type Pending interface {
	// Relay sends early, then joins client to the far end until either
	// closes. It owns client.
	Relay(client net.Conn, early []byte)
	// Abandon releases the far end unused.
	Abandon()
}

// Child is a running child process.
type Child interface {
	// Wait waits for the child to exit. It is called once.
	Wait() error
	// Kill ends the child.
	Kill()
}

// SpawnFunc starts a child that serves listener and speaks over control (its
// end of the socket pair). The files are the caller's to close after it
// returns.
type SpawnFunc func(listener, control *os.File) (Child, error)

// SupervisorConfig is what a Supervisor needs.
type SupervisorConfig struct {
	// Listener is the proxy's listening socket. The Supervisor never accepts
	// on it: it waits until it is readable, and starts a child to accept.
	Listener *net.TCPListener
	Handler  Handler
	Spawn    SpawnFunc
	// HandshakeTimeout bounds how long the broker works on a request, how
	// long a destination reached for a client waits for the child to hand the
	// client over, and how long a write to the child may block: a child that
	// does not read its answers for that long is ended.
	HandshakeTimeout time.Duration
	// AuthFailures is the rate of refused secrets and connection owners
	// past which the broker logs a warning. Refusals are answered at once:
	// a secret is 256 bits, and an answer held back would hold a handshake
	// slot in the child. Nil logs none.
	AuthFailures *rate.Limiter
	// Owner finds the account that owns a client's connection. Nil is
	// SocketOwner, on the platforms that have it. Every request and every
	// client handed over must come from a connection owned by the account
	// that registered its secret.
	Owner OwnerFunc
	// SkipOwnerCheck accepts clients whatever account owns their
	// connection.
	SkipOwnerCheck bool
	Logger         *slog.Logger
}

// Supervisor starts children on the proxy's listener as connections arrive,
// and serves their requests.
type Supervisor struct {
	cfg  SupervisorConfig
	want *net.TCPAddr
	// wait is a copy of the listener to wait on. Its descriptor is never
	// asked for (os.File.Fd), which would make the socket blocking.
	wait *os.File

	mu      sync.Mutex
	spawned int

	failures seldom.Log
}

// maxInFlight bounds a child's requests the broker has not answered or whose
// clients it has not yet been handed. A child has at most DefaultMaxHandshakes
// connections in their handshakes, each with one request at a time, so this is
// well above what a working child reaches; past it, requests are answered
// CodeLimited.
const maxInFlight = 4096

// Bounds on the pause after a child that did not last.
const (
	spawnBackoffMin = time.Second
	spawnBackoffMax = 30 * time.Second
)

// NewSupervisor checks cfg and returns a Supervisor.
func NewSupervisor(cfg SupervisorConfig) (*Supervisor, error) {
	if cfg.Listener == nil || cfg.Handler == nil || cfg.Spawn == nil {
		return nil, errors.New("jobproxy: a Supervisor needs a Listener, a Handler and a Spawn")
	}
	want, ok := cfg.Listener.Addr().(*net.TCPAddr)
	if !ok {
		return nil, fmt.Errorf("jobproxy: the listener's address is a %T", cfg.Listener.Addr())
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Owner == nil && !cfg.SkipOwnerCheck {
		if socketOwner == nil {
			return nil, fmt.Errorf("%w: a Supervisor needs SkipOwnerCheck here", ErrNoOwnerLookup)
		}
		cfg.Owner = socketOwner
	}
	wait, err := cfg.Listener.File()
	if err != nil {
		return nil, fmt.Errorf("jobproxy: %w", err)
	}
	return &Supervisor{cfg: cfg, want: want, wait: wait}, nil
}

// Spawned reports how many children have been started.
func (s *Supervisor) Spawned() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.spawned
}

// Run starts a child whenever a connection waits and none is running, until
// ctx ends. A Supervisor runs once.
func (s *Supervisor) Run(ctx context.Context) error {
	defer func() { _ = s.wait.Close() }()
	backoff := time.Duration(0)
	for {
		if err := waitReadable(ctx, s.wait); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("jobproxy: waiting for a connection: %w", err)
		}
		started := time.Now()
		err := s.runChild(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err == nil {
			backoff = 0 // it exited when idle
			continue
		}
		s.cfg.Logger.Error("job proxy child failed", "error", err)
		// One that failed soon after the last is started again only after a
		// pause, so a child that cannot start is not started in a loop.
		if time.Since(started) >= spawnBackoffMax {
			backoff = 0
		}
		backoff = min(max(2*backoff, spawnBackoffMin), spawnBackoffMax)
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil
		}
	}
}

// runChild starts one child and serves it until it exits.
func (s *Supervisor) runChild(ctx context.Context) error {
	lnFile, err := s.cfg.Listener.File()
	if err != nil {
		return err
	}
	defer func() { _ = lnFile.Close() }()
	conn, theirs, err := newSocketPair()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	child, err := s.cfg.Spawn(lnFile, theirs)
	_ = theirs.Close()
	if err != nil {
		return fmt.Errorf("starting: %w", err)
	}
	s.mu.Lock()
	s.spawned++
	s.mu.Unlock()
	s.cfg.Logger.Debug("job proxy child started")
	serr := s.serve(ctx, conn)
	child.Kill()
	werr := child.Wait()
	if serr != nil {
		return serr
	}
	if werr != nil && ctx.Err() == nil {
		return fmt.Errorf("exited: %w", werr)
	}
	s.cfg.Logger.Debug("job proxy child exited")
	return nil
}

// session is the state of one child's socket pair.
type session struct {
	s    *Supervisor
	ctx  context.Context
	conn *net.UnixConn
	fail func(error) // ends the session for a fault of the child's

	writeMu sync.Mutex

	mu sync.Mutex
	// inUse holds an id from its check or connect until its result is
	// written, and for a connect that succeeded, until its handoff or
	// abandon.
	inUse map[uint32]bool
	// working cancels the requests being answered.
	working map[uint32]context.CancelFunc
	pending map[uint32]*waiting
}

// waiting is a destination waiting for its client's handoff.
type waiting struct {
	p      Pending
	timer  *time.Timer
	client netip.AddrPort // the client the child asked for
	uid    int            // who registered its secret
}

// serve answers the child's frames until the socket pair closes, the child
// breaks the rules, or ctx ends. It returns an error for a broken rule.
func (s *Supervisor) serve(ctx context.Context, conn *net.UnixConn) (rerr error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	ss := &session{s: s, ctx: ctx, conn: conn, fail: cancel, inUse: map[uint32]bool{},
		working: map[uint32]context.CancelFunc{}, pending: map[uint32]*waiting{}}
	r := newFrameReader(conn)
	var wg sync.WaitGroup
	defer func() {
		if err := context.Cause(ctx); errors.Is(err, errChild) {
			rerr = err
		}
		cancel(nil)
		_ = conn.Close()
		wg.Wait()
		r.close()
		ss.abandonAll()
	}()
	for {
		f, fd, err := r.next()
		if err != nil {
			if errors.Is(err, errFrame) {
				return err
			}
			return nil // the child closed its end, or exited
		}
		if err := ss.dispatch(f, fd, &wg); err != nil {
			return err
		}
	}
}

// errChild is a fault of the child's that is not in a frame it sent.
var errChild = errors.New("job proxy child")

// write writes one frame to the child. A child that leaves it unread for
// HandshakeTimeout is at fault.
func (ss *session) write(f Frame) error {
	b, err := AppendFrame(nil, f)
	if err != nil {
		return err
	}
	ss.writeMu.Lock()
	defer ss.writeMu.Unlock()
	if err := ss.ctx.Err(); err != nil {
		return err
	}
	_ = ss.conn.SetWriteDeadline(time.Now().Add(ss.s.cfg.HandshakeTimeout))
	if err := writeFrame(ss.conn, b, -1); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			err = fmt.Errorf("%w: it has not read its answers for %v", errChild, ss.s.cfg.HandshakeTimeout)
			ss.fail(err)
		}
		return err
	}
	return nil
}

func (ss *session) dispatch(f Frame, fd int, wg *sync.WaitGroup) error {
	switch f.Type {
	case FrameCheck, FrameConnect:
		ss.mu.Lock()
		taken, full := ss.inUse[f.ID], len(ss.inUse) >= maxInFlight
		var ctx context.Context
		if !taken && !full {
			ss.inUse[f.ID] = true
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ss.ctx, ss.s.cfg.HandshakeTimeout)
			ss.working[f.ID] = cancel
		}
		ss.mu.Unlock()
		if taken {
			return fmt.Errorf("%w: id %d is in use", errFrame, f.ID)
		}
		if full {
			// Answered here, so the requests waiting cost no more than
			// maxInFlight of them; a child that does not read is ended.
			return ss.write(Frame{Type: FrameResult, ID: f.ID, Code: CodeLimited})
		}
		wg.Add(1)
		go func() { defer wg.Done(); ss.answer(ctx, f) }()
	case FrameHandoff:
		client, err := ss.s.adopt(fd)
		w := ss.take(f.ID)
		switch {
		case errors.Is(err, errDeparted):
			// The client left after its answer: nothing the child did.
			if w != nil {
				w.p.Abandon()
			}
			return nil
		case err != nil:
			if w != nil {
				w.p.Abandon()
			}
			return err
		case w == nil:
			// Its wait ran out, or it was never connected.
			_ = client.Close()
			return nil
		}
		// The addresses are the socket's own, not what the child says.
		from := unmapAP(client.RemoteAddr().(*net.TCPAddr).AddrPort()) //nolint:forcetypeassert // adopt checked
		if from != w.client {
			_ = client.Close()
			w.p.Abandon()
			return fmt.Errorf("%w: it handed over the client %v for a request from %v", errFrame, from, w.client)
		}
		// The owner lookup can take milliseconds (a table of every socket
		// on macOS), so it runs off this loop. There are at most as many
		// as requests the Handler let reach a destination.
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !ss.s.ownedBy(w.uid, from) {
				// The client's port may have changed hands since its request.
				ss.s.countFailure()
				_ = client.Close()
				w.p.Abandon()
				return
			}
			go w.p.Relay(client, f.Early)
		}()
	case FrameAbandon:
		// Under one lock: answer moves a request from working to pending
		// under the same lock, so one of the two is found.
		ss.mu.Lock()
		w := ss.takeLocked(f.ID)
		cancel := ss.working[f.ID]
		ss.mu.Unlock()
		switch {
		case w != nil:
			w.p.Abandon()
		case cancel != nil:
			// The child gave up on a request still being answered.
			cancel()
		}
	default:
		return fmt.Errorf("%w: type %#x from the child", errFrame, f.Type)
	}
	return nil
}

// answer serves a check or a connect under ctx, which ends when the child
// gives up on it or HandshakeTimeout passes, and writes its result.
func (ss *session) answer(ctx context.Context, f Frame) {
	h := ss.s.cfg.Handler
	var code Code
	var p Pending
	uid, owned := ss.s.owned(f.Secret, f.Client)
	switch {
	case !owned:
		code = CodeBadCredential
	case f.Type == FrameCheck:
		code = h.Check(f.Secret)
	default:
		p, code = h.Connect(ctx, Request{Proto: f.Proto, Secret: f.Secret, Host: f.Host, Port: f.Port, Client: f.Client})
		if p != nil && code != CodeOK {
			p.Abandon()
			p = nil
		}
		if code == CodeOK && p == nil {
			code = CodeFailed
		}
	}
	if code == CodeBadCredential {
		ss.s.countFailure()
	}
	ss.mu.Lock()
	// Whether the child gave up, or the session ended, is read under the
	// lock FrameAbandon takes, and before the cancel below ends ctx.
	gaveUp := ctx.Err() != nil
	if cancel := ss.working[f.ID]; cancel != nil {
		cancel()
		delete(ss.working, f.ID)
	}
	if p != nil && gaveUp {
		// Release it now rather than park it.
		ss.mu.Unlock()
		p.Abandon()
		p = nil
		code = CodeFailed
		ss.mu.Lock()
	}
	if p != nil {
		id := f.ID
		ss.pending[id] = &waiting{p: p, client: unmapAP(f.Client), uid: uid, timer: time.AfterFunc(ss.s.cfg.HandshakeTimeout, func() {
			if w := ss.take(id); w != nil {
				w.p.Abandon()
			}
		})}
	}
	ss.mu.Unlock()
	err := ss.write(Frame{Type: FrameResult, ID: f.ID, Code: code})
	if p == nil {
		ss.mu.Lock()
		delete(ss.inUse, f.ID)
		ss.mu.Unlock()
	}
	if err != nil {
		if w := ss.take(f.ID); w != nil {
			w.p.Abandon()
		}
	}
}

// take removes and returns the destination waiting under id.
func (ss *session) take(id uint32) *waiting {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.takeLocked(id)
}

func (ss *session) takeLocked(id uint32) *waiting {
	w := ss.pending[id]
	if w != nil {
		w.timer.Stop()
		delete(ss.pending, id)
		delete(ss.inUse, id)
	}
	return w
}

func (ss *session) abandonAll() {
	ss.mu.Lock()
	ws := ss.pending
	ss.pending = map[uint32]*waiting{}
	ss.mu.Unlock()
	for _, w := range ws {
		w.timer.Stop()
		w.p.Abandon()
	}
}

// owned reports whether the connection from client is owned by the account
// that registered secret, and that account's user id.
func (s *Supervisor) owned(secret []byte, client netip.AddrPort) (int, bool) {
	uid, ok := s.cfg.Handler.Owner(secret)
	if !ok {
		return 0, false
	}
	return uid, s.ownedBy(uid, client)
}

// ownedBy reports whether the connection from client to the proxy is owned
// by uid. It logs a refusal without the secret.
func (s *Supervisor) ownedBy(uid int, client netip.AddrPort) bool {
	if s.cfg.SkipOwnerCheck {
		return true
	}
	got, err := s.cfg.Owner(unmapAP(client), unmapAP(s.want.AddrPort()))
	switch {
	case err != nil:
		s.cfg.Logger.Warn("job proxy client refused: its connection's owner is not known", "client", client, "error", err)
		return false
	case got != uid:
		s.cfg.Logger.Warn("job proxy client refused: its connection is not owned by the account that registered its secret",
			"client", client, "client_uid", got, "registered_uid", uid)
		return false
	}
	return true
}

// countFailure counts a refusal against AuthFailures, and past its rate
// logs a warning, seldom.
func (s *Supervisor) countFailure() {
	if s.cfg.AuthFailures != nil && !s.cfg.AuthFailures.Allow() {
		s.failures.Warn(s.cfg.Logger, "job proxy refusals are past CCB_JOB_PROXY_AUTH_FAILURE_RATE")
	}
}

// errDeparted is a handed-over client that has already gone: its connection
// was reset after the child answered it, which any client can do.
var errDeparted = errors.New("the client left before its handoff")

// adopt takes the descriptor of a handoff as a connection, if it is a TCP
// connection to the proxy's port from a loopback address. A connection whose
// peer has already reset it is errDeparted; anything else not as it should be
// is the child's fault.
func (s *Supervisor) adopt(fd int) (net.Conn, error) {
	f := os.NewFile(uintptr(fd), "job-proxy-client") //nolint:gosec // a descriptor
	c, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("%w: the handed-over descriptor is not a connection: %v", errFrame, err) //nolint:errorlint // one wrapped error
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("%w: the handed-over connection is a %T", errFrame, c)
	}
	local, lok := tc.LocalAddr().(*net.TCPAddr)
	if !lok || local == nil || !local.IP.Equal(s.want.IP) || local.Port != s.want.Port {
		_ = c.Close()
		return nil, fmt.Errorf("%w: the handed-over connection, to %v, is not one to the proxy", errFrame, tc.LocalAddr())
	}
	// A reset connection has no peer address any more.
	remote, rok := tc.RemoteAddr().(*net.TCPAddr)
	if tc.RemoteAddr() == nil || rok && remote == nil {
		_ = c.Close()
		return nil, errDeparted
	}
	if !rok || !remote.IP.IsLoopback() {
		_ = c.Close()
		return nil, fmt.Errorf("%w: the handed-over connection, %v to %v, is not one to the proxy", errFrame, tc.RemoteAddr(), tc.LocalAddr())
	}
	return tc, nil
}
