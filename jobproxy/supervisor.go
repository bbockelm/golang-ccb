package jobproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Handler is what the broker does for the child's requests. Its methods are
// called concurrently.
type Handler interface {
	// Check reports whether secret is a registered credential.
	Check(secret []byte) Code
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
	// HandshakeTimeout bounds how long a destination reached for a client
	// waits for the child to hand the client over.
	HandshakeTimeout time.Duration
	// AuthFailures paces answers to bad credentials: past its rate, each
	// waits its turn, up to HandshakeTimeout. Nil does not pace them.
	AuthFailures *rate.Limiter
	Logger       *slog.Logger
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
}

// maxInFlight bounds a child's requests the broker has not answered or whose
// clients it has not yet been handed.
const maxInFlight = 1024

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

	writeMu sync.Mutex

	mu      sync.Mutex
	inUse   map[uint32]bool
	pending map[uint32]*waiting
}

// waiting is a destination waiting for its client's handoff.
type waiting struct {
	p     Pending
	timer *time.Timer
}

// serve answers the child's frames until the socket pair closes, the child
// breaks the rules, or ctx ends. It returns an error for a broken rule.
func (s *Supervisor) serve(ctx context.Context, conn *net.UnixConn) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	ss := &session{s: s, ctx: ctx, conn: conn, inUse: map[uint32]bool{}, pending: map[uint32]*waiting{}}
	r := newFrameReader(conn)
	var wg sync.WaitGroup
	defer func() {
		cancel()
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

func (ss *session) dispatch(f Frame, fd int, wg *sync.WaitGroup) error {
	switch f.Type {
	case FrameCheck, FrameConnect:
		ss.mu.Lock()
		taken, full := ss.inUse[f.ID], len(ss.inUse) >= maxInFlight
		if !taken && !full {
			ss.inUse[f.ID] = true
		}
		ss.mu.Unlock()
		if taken {
			return fmt.Errorf("%w: id %d is in use", errFrame, f.ID)
		}
		if full {
			return fmt.Errorf("%w: more than %d requests in flight", errFrame, maxInFlight)
		}
		wg.Add(1)
		go func() { defer wg.Done(); ss.answer(f) }()
	case FrameHandoff:
		client, err := ss.s.adopt(fd)
		if err != nil {
			return err
		}
		w := ss.take(f.ID)
		if w == nil {
			// Its wait ran out, or it was never connected.
			_ = client.Close()
			return nil
		}
		go w.p.Relay(client, f.Early)
	case FrameAbandon:
		if w := ss.take(f.ID); w != nil {
			w.p.Abandon()
		}
	default:
		return fmt.Errorf("%w: type %#x from the child", errFrame, f.Type)
	}
	return nil
}

// answer serves a check or a connect and writes its result.
func (ss *session) answer(f Frame) {
	h := ss.s.cfg.Handler
	var code Code
	var p Pending
	if f.Type == FrameCheck {
		code = h.Check(f.Secret)
	} else {
		p, code = h.Connect(ss.ctx, Request{Proto: f.Proto, Secret: f.Secret, Host: f.Host, Port: f.Port})
		if code != CodeOK && p != nil {
			p.Abandon()
			p = nil
		}
	}
	if code == CodeBadCredential {
		ss.s.pace(ss.ctx)
	}
	ss.mu.Lock()
	if code == CodeOK && p != nil {
		id := f.ID
		ss.pending[id] = &waiting{p: p, timer: time.AfterFunc(ss.s.cfg.HandshakeTimeout, func() {
			if w := ss.take(id); w != nil {
				w.p.Abandon()
			}
		})}
	} else {
		delete(ss.inUse, f.ID)
	}
	ss.mu.Unlock()
	b, err := AppendFrame(nil, Frame{Type: FrameResult, ID: f.ID, Code: code})
	if err == nil {
		ss.writeMu.Lock()
		err = writeFrame(ss.conn, b, -1)
		ss.writeMu.Unlock()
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

// pace holds the answer to a bad credential past the rate of AuthFailures.
func (s *Supervisor) pace(ctx context.Context) {
	lim := s.cfg.AuthFailures
	if lim == nil {
		return
	}
	r := lim.Reserve()
	if !r.OK() {
		return
	}
	d := r.Delay()
	if d <= 0 {
		return
	}
	if d > s.cfg.HandshakeTimeout {
		r.Cancel()
		d = s.cfg.HandshakeTimeout
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// adopt takes the descriptor of a handoff as a connection, if it is a TCP
// connection to the proxy's port from a loopback address.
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
	remote, rok := tc.RemoteAddr().(*net.TCPAddr)
	if !lok || !rok || !local.IP.Equal(s.want.IP) || local.Port != s.want.Port || !remote.IP.IsLoopback() {
		_ = c.Close()
		return nil, fmt.Errorf("%w: the handed-over connection, %v to %v, is not one to the proxy", errFrame, tc.RemoteAddr(), tc.LocalAddr())
	}
	return tc, nil
}
