package jobproxy

import (
	"bufio"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// Defaults for a child.
const (
	DefaultIdleTimeout      = time.Minute
	DefaultHandshakeTimeout = 10 * time.Second
	// DefaultPreAuthTimeout is how long a new connection has to send its
	// first byte.
	DefaultPreAuthTimeout = 2 * time.Second
	// DefaultMaxHandshakes is how many connections a child parses at once.
	DefaultMaxHandshakes = 1024
	// DefaultMaxAuthenticatedPerSecret is the broker's default cap on one
	// job's connections, CCB_JOB_PROXY_MAX_STREAMS_PER_JOB.
	DefaultMaxAuthenticatedPerSecret = 64
)

// ChildConfig is what RunChild needs.
type ChildConfig struct {
	// Listener is the proxy's listening socket, shared with the broker.
	Listener net.Listener
	// Control is the child's end of the socket pair to the broker.
	Control *net.UnixConn
	// IdleTimeout is how long the child waits with no connection in progress
	// before it exits.
	IdleTimeout time.Duration
	// HandshakeTimeout bounds a client's greeting and request.
	HandshakeTimeout time.Duration
	// PreAuthTimeout bounds the wait for a connection's first byte.
	PreAuthTimeout time.Duration
	// MaxHandshakes bounds the connections being parsed at once. When it is
	// reached, the oldest connection whose secret the broker has not
	// accepted is closed to make room.
	MaxHandshakes int
	// MaxAuthenticatedPerSecret bounds the connections of one secret that,
	// accepted and still in their handshakes, may not be evicted. Zero is
	// DefaultMaxAuthenticatedPerSecret.
	MaxAuthenticatedPerSecret int
	Logger                    *slog.Logger
}

func (c *ChildConfig) defaults() {
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if c.PreAuthTimeout <= 0 || c.PreAuthTimeout > c.HandshakeTimeout {
		c.PreAuthTimeout = min(DefaultPreAuthTimeout, c.HandshakeTimeout)
	}
	if c.MaxAuthenticatedPerSecret <= 0 {
		c.MaxAuthenticatedPerSecret = DefaultMaxAuthenticatedPerSecret
	}
	if c.MaxHandshakes <= 0 {
		c.MaxHandshakes = DefaultMaxHandshakes
		// Leave descriptors for the listener, the socket pair and the
		// runtime.
		if n := descriptorLimit() - 64; n > 0 && n < c.MaxHandshakes {
			c.MaxHandshakes = max(n, 16)
		}
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
}

// RunChild accepts and parses connections on cfg.Listener until it has been
// idle for cfg.IdleTimeout, the broker closes the socket pair, or ctx ends. It
// closes its copy of the listener, not the socket, so connections that arrive
// as it exits wait for the broker to start another child.
//
// The process running it is to have given up its credentials and file access
// already: it reads what anyone on the host may send to the proxy's port.
func RunChild(ctx context.Context, cfg ChildConfig) error {
	cfg.defaults()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &child{cfg: cfg, pending: map[uint32]chan Code{}, fresh: list.New(), authed: map[string]int{}}
	defer func() { _ = cfg.Listener.Close() }()

	readErr := make(chan error, 1)
	go func() { readErr <- c.readResults(); cancel() }()
	go func() { <-ctx.Done(); _ = cfg.Control.Close(); _ = cfg.Listener.Close() }()

	slots := make(chan struct{}, cfg.MaxHandshakes)
	accepted := make(chan *incoming)
	acceptErr := make(chan error, 1)
	go func() {
		for {
			conn, err := cfg.Listener.Accept()
			if err != nil {
				acceptErr <- err
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				// Full: make room by closing the oldest connection that has
				// not presented a credential, then wait for its slot.
				c.evictOldest()
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					_ = conn.Close()
					return
				}
			}
			// Queued here, in the order of arrival, so the oldest is
			// evicted first.
			in := c.admit(ctx, conn)
			select {
			case accepted <- in:
			case <-ctx.Done():
				in.cancel()
				c.unlist(in.fresh)
				_ = conn.Close()
				return
			}
		}
	}()

	var wg sync.WaitGroup
	defer wg.Wait()
	done := make(chan struct{})
	active := 0
	// closing is set once the child has stopped accepting because it was
	// idle; it exits when the connections accepted until then are done.
	closing, acceptDone := false, false
	idle := time.NewTimer(cfg.IdleTimeout)
	defer idle.Stop()
	for {
		select {
		case in := <-accepted:
			active++
			idle.Stop()
			wg.Add(1)
			go func() {
				defer wg.Done()
				c.handle(in)
				<-slots
				select {
				case done <- struct{}{}:
				case <-ctx.Done():
				}
			}()
		case <-done:
			if active--; active > 0 {
				continue
			}
			if !closing {
				idle.Reset(cfg.IdleTimeout)
			} else if acceptDone {
				return nil
			}
		case <-idle.C:
			if active == 0 && !closing {
				cfg.Logger.Debug("job proxy child idle; exiting")
				closing = true
				_ = cfg.Listener.Close()
			}
		case err := <-acceptErr:
			acceptDone = true
			if closing {
				if active == 0 {
					return nil
				}
				continue
			}
			cancel()
			if ctx.Err() != nil && errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accepting: %w", err)
		case <-ctx.Done():
			select {
			case err := <-readErr:
				if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					return err
				}
			default:
			}
			return nil
		}
	}
}

// child is RunChild's state.
type child struct {
	cfg ChildConfig

	writeMu sync.Mutex

	mu      sync.Mutex
	nextID  uint32
	pending map[uint32]chan Code
	closed  bool

	// fresh holds the cancel funcs of connections whose secret the broker
	// has not accepted, oldest first: those that may be evicted.
	freshMu sync.Mutex
	fresh   *list.List
	authed  map[string]int // connections in their handshakes per accepted secret
}

// evictOldest ends the oldest connection whose secret the broker has not
// accepted, if there is one.
func (c *child) evictOldest() {
	c.freshMu.Lock()
	e := c.fresh.Front()
	if e != nil {
		c.fresh.Remove(e)
	}
	c.freshMu.Unlock()
	if e != nil {
		e.Value.(context.CancelFunc)()
	}
}

// unlist takes e off the list of connections that may be evicted.
func (c *child) unlist(e *list.Element) {
	c.freshMu.Lock()
	c.fresh.Remove(e) // a no-op once it is off the list
	c.freshMu.Unlock()
}

// readResults delivers the broker's results until the socket pair closes.
func (c *child) readResults() error {
	defer func() {
		c.mu.Lock()
		c.closed = true
		for id, ch := range c.pending {
			close(ch)
			delete(c.pending, id)
		}
		c.mu.Unlock()
	}()
	buf := make([]byte, 0, 512)
	tmp := make([]byte, 512)
	for {
		n, err := c.cfg.Control.Read(tmp)
		buf = append(buf, tmp[:n]...)
		for {
			f, used, derr := DecodeFrame(buf)
			if derr != nil {
				return derr
			}
			if used == 0 {
				break
			}
			buf = buf[:copy(buf, buf[used:])]
			if f.Type != FrameResult {
				return fmt.Errorf("%w: type %#x from the broker", errFrame, f.Type)
			}
			c.mu.Lock()
			if ch, ok := c.pending[f.ID]; ok {
				ch <- f.Code
				delete(c.pending, f.ID)
			}
			c.mu.Unlock()
		}
		if err != nil {
			return err
		}
	}
}

// ask sends f, whose ID it sets, and waits for the broker's result.
func (c *child) ask(ctx context.Context, f Frame) (uint32, Code) {
	ch := make(chan Code, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, CodeFailed
	}
	for {
		c.nextID++
		if _, taken := c.pending[c.nextID]; !taken {
			break
		}
	}
	f.ID = c.nextID
	c.pending[f.ID] = ch
	c.mu.Unlock()
	if err := c.send(f, -1); err != nil {
		c.forget(f.ID)
		return f.ID, CodeFailed
	}
	select {
	case code, ok := <-ch:
		if !ok {
			return f.ID, CodeFailed
		}
		return f.ID, code
	case <-ctx.Done():
		c.forget(f.ID)
		// The broker stops working on it, or releases what it reached.
		_ = c.send(Frame{Type: FrameAbandon, ID: f.ID}, -1)
		return f.ID, CodeFailed
	}
}

func (c *child) forget(id uint32) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

// send writes one frame, with fd as SCM_RIGHTS when it is not -1.
func (c *child) send(f Frame, fd int) error {
	b, err := AppendFrame(nil, f)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return writeFrame(c.cfg.Control, b, fd)
}

// incoming is a connection accepted and not yet handled.
type incoming struct {
	conn   net.Conn
	start  time.Time
	ctx    context.Context // ends at HandshakeTimeout, or on eviction
	cancel context.CancelFunc
	fresh  *list.Element // on c.fresh until it presents a credential
}

// admit puts conn at the back of the connections that may be evicted.
func (c *child) admit(ctx context.Context, conn net.Conn) *incoming {
	in := &incoming{conn: conn, start: time.Now()}
	in.ctx, in.cancel = context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
	c.freshMu.Lock()
	in.fresh = c.fresh.PushBack(in.cancel)
	c.freshMu.Unlock()
	return in
}

// handle parses one connection and hands it to the broker if the broker
// connected it.
func (c *child) handle(in *incoming) {
	conn, hctx, e, start := in.conn, in.ctx, in.fresh, in.start
	defer func() { _ = conn.Close() }()
	defer in.cancel()
	defer c.unlist(e)
	_ = conn.SetDeadline(start.Add(c.cfg.PreAuthTimeout))
	stop := context.AfterFunc(hctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	br := bufio.NewReaderSize(conn, maxHTTPHead)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if hctx.Err() != nil {
		return
	}
	_ = conn.SetDeadline(start.Add(c.cfg.HandshakeTimeout))
	a := &connAsker{c: c, ctx: hctx, fresh: e, client: clientAddr(conn)}
	defer a.done()
	var ok bool
	if first[0] == socksVersion {
		ok, err = serveSOCKS5(br, conn, a)
	} else {
		ok, err = serveHTTP(br, conn, a)
	}
	switch {
	case ok && err == nil:
		early, _ := br.Peek(br.Buffered())
		if herr := c.handoff(conn, a.connectID, early); herr != nil {
			c.cfg.Logger.Debug("job proxy handoff failed", "error", herr)
			_ = c.send(Frame{Type: FrameAbandon, ID: a.connectID}, -1)
		}
	case ok:
		_ = c.send(Frame{Type: FrameAbandon, ID: a.connectID}, -1)
	}
	if err != nil && !errors.Is(err, errRefused) {
		c.cfg.Logger.Debug("job proxy connection ended in its handshake", "error", err)
	}
}

// handoff passes conn, and what was read of it past the request, to the
// broker.
func (c *child) handoff(conn net.Conn, id uint32, early []byte) error {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return fmt.Errorf("a %T cannot be handed over", conn)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	if err := raw.Control(func(fd uintptr) {
		sendErr = c.send(Frame{Type: FrameHandoff, ID: id, Early: early}, int(fd)) //nolint:gosec // a descriptor
	}); err != nil {
		return err
	}
	return sendErr
}

// connAsker is one connection's asker: it remembers the id of its connect,
// which its handoff names.
type connAsker struct {
	c         *child
	ctx       context.Context
	fresh     *list.Element
	secret    string         // the accepted secret, once it counts against MaxAuthenticatedPerSecret
	client    netip.AddrPort // the client's address, which the broker checks the owner of
	connectID uint32
}

// clientAddr is conn's peer address.
func clientAddr(conn net.Conn) netip.AddrPort {
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return a.AddrPort()
	}
	return netip.AddrPort{}
}

func (a *connAsker) check(secret []byte) Code {
	_, code := a.c.ask(a.ctx, Frame{Type: FrameCheck, Secret: secret, Client: a.client})
	if code == CodeOK {
		a.authenticated(secret)
	}
	return code
}

func (a *connAsker) connect(r Request) Code {
	id, code := a.c.ask(a.ctx, Frame{Type: FrameConnect, Proto: r.Proto, Secret: r.Secret, Host: r.Host, Port: r.Port, Client: a.client})
	a.connectID = id
	if code == CodeOK {
		a.authenticated(r.Secret)
	}
	return code
}

// authenticated takes the connection off the list of those that may be
// evicted, now that the broker has accepted its secret, unless that secret
// already holds MaxAuthenticatedPerSecret connections in their handshakes.
func (a *connAsker) authenticated(secret []byte) {
	if a.secret != "" {
		return
	}
	c := a.c
	key := string(secret)
	c.freshMu.Lock()
	defer c.freshMu.Unlock()
	if c.authed[key] >= c.cfg.MaxAuthenticatedPerSecret {
		return
	}
	c.authed[key]++
	a.secret = key
	c.fresh.Remove(a.fresh)
}

// done releases what the connection held among the authenticated.
func (a *connAsker) done() {
	if a.secret == "" {
		return
	}
	c := a.c
	c.freshMu.Lock()
	if c.authed[a.secret]--; c.authed[a.secret] <= 0 {
		delete(c.authed, a.secret)
	}
	c.freshMu.Unlock()
}
