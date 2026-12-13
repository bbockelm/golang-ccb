// Package wscarrier implements a WebSocket carrier for CCB tunneling: the
// inside<->outside CCB link rides a single long-lived WebSocket to an HTTPS port
// on the outside CCB, so a node that forbids arbitrary outbound TCP (but permits
// HTTPS) can still tunnel, and the whole node lives on ONE TCP connection (yamux
// multiplexes over it, layered by transport/carrier).
//
// The carrier is transport-only: it moves opaque bytes and delegates
// authentication to callbacks. The client presents a bearer token; the server
// verifies it via a TokenVerifier and maps it to an identity. The CCB layer wires
// HTCondor token discovery (IDTOKEN/SciToken) into these callbacks, so this
// package has no HTCondor dependency.
package wscarrier

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/net/http/httpproxy"
)

// DefaultPath is the HTTP path the WebSocket upgrade is served on.
const DefaultPath = "/ccb/tunnel"

// MarkerHeader is set, to "1", on every response the carrier listener writes.
// A client uses it to tell the broker's own answer from one an intermediary
// wrote instead: a refusal from the broker is final, while an upgrade a proxy
// refused can be retried another way.
const MarkerHeader = "X-HTC-CCB"

// TokenVerifier validates a client's bearer token and returns an identity string
// for logging/authorization (e.g. the token subject). A non-nil error rejects the
// connection with 401. Called with the request context.
type TokenVerifier func(ctx context.Context, token string) (identity string, err error)

// TokenSource returns the bearer token to present to the server. Called once per
// dial so a rotating credential is re-read.
type TokenSource func(ctx context.Context) (string, error)

// ListenConfig configures the acceptor (outside CCB) side.
type ListenConfig struct {
	// Addr is the TCP listen address ("host:port" or ":port").
	Addr string
	// Inner, if set, is served instead of binding Addr, and Addr is ignored.
	//
	// For a listener that is already bound: one inherited from a supervisor or
	// socket activation, or one a test bound itself so that the port it tells
	// peers to dial cannot be taken by anyone else in between. Close() closes
	// it, so ownership passes to this Listener.
	Inner net.Listener
	// Path is the upgrade path (default DefaultPath).
	Path string
	// TLS, if set, serves HTTPS (wss). nil serves plaintext HTTP (ws) -- test/dev
	// only; production must set TLS.
	TLS *tls.Config
	// Verify authenticates each client's bearer token. Required unless
	// AllowUnauthenticated is set.
	Verify TokenVerifier
	// AllowUnauthenticated serves the upgrade with no credential at all.
	//
	// A bearer token in the upgrade header is readable by any TLS-intercepting
	// proxy on the path, which is a reusable pool credential in the hands of a
	// component that only needed to pass bytes. The identity it establishes is
	// discarded here anyway: the CEDAR handshake that follows authenticates the
	// peer by proof of possession, without putting the credential on the wire,
	// and that is the identity every authorization decision uses.
	//
	// It must be set explicitly: a nil Verify alone is an error, so a listener
	// is never unauthenticated by omission.
	AllowUnauthenticated bool
	// ReadLimit caps a single inbound WebSocket message. Zero means unlimited
	// when a token is required (yamux bounds its own windows), and
	// DefaultUnauthReadLimit when it is not.
	ReadLimit int64
	// MaxSessions caps concurrently-held carrier pipes (default
	// DefaultMaxSessions). One pipe per inside broker, so this is a node count.
	MaxSessions int
	// MaxPerSource caps concurrent pipes from one remote address. Zero disables
	// it, which is the default: where a site intercepts TLS, every legitimate
	// node arrives from the proxy's single address, so this would throttle the
	// one source that must not be throttled. Useful only for brokers reached
	// directly.
	MaxPerSource int
	// ReadHeaderTimeout, ReadTimeout and IdleTimeout bound the HTTP side of the
	// upgrade; zero takes the Default* value. They apply whether or not a token
	// is required -- the request is parsed before any credential is seen, so
	// without them a peer can hold a slot indefinitely while sending nothing.
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	IdleTimeout       time.Duration
	// MaxUnauthorized caps the pipes whose peers are not yet authorized, when
	// serving without a token. Zero means UnauthorizedLimit(MaxSessions).
	MaxUnauthorized int
	// Admit, if set, decides whether a peer may open a pipe. It runs once per
	// pipe, with the request's RemoteAddr: at a WebSocket upgrade, before the
	// token check, and when an HTTPS carrier session is created. A refusal is
	// answered 503, with the Retry-After RetryAfterOf gives the error. The
	// Ticket it returns travels with the pipe (see Ticketed).
	Admit func(remote string) (Ticket, error)
	// Screen, if set, refuses a peer before an HTTPS carrier SYN is answered,
	// as Admit would, without admitting anything.
	Screen func(remote string) error
	// Rejected, if set, is told of each carrier request refused for its
	// credential, its form or its size, and of each WebSocket message over
	// the read limit from a peer not yet authorized.
	Rejected func(remote string, why Rejection)
	// UnauthorizedSocketBuffer is, when serving without a token, the size in
	// bytes each accepted connection's kernel receive and send buffers
	// (SO_RCVBUF, SO_SNDBUF) are set to as it is accepted, until a pipe on it
	// is authorized; they are then set to AuthorizedSocketBuffer. Zero takes
	// the Default* sizes; negative leaves the kernel's buffers alone. The
	// buffers are set on the accepted connection, never on the listening
	// socket, so the TCP window scale negotiated in the handshake is the
	// kernel's own.
	UnauthorizedSocketBuffer int
	AuthorizedSocketBuffer   int
	// SetSocketBuffer sets one accepted connection's buffers to size; nil
	// sets them on a connection with SetReadBuffer and SetWriteBuffer (a
	// *net.TCPConn) and does nothing to any other. For tests.
	SetSocketBuffer func(c net.Conn, size int)
	// Pressure sets the Retry-After of refusals for capacity (see Busy). Nil
	// means one of the listener's own, on the system clock.
	Pressure *Pressure
	// Mount, if set, builds a handler for the requests on Path that are not
	// WebSocket upgrades -- every POST, and everything under Path + "/". It is
	// how a second carrier shares this listener's port, session limits,
	// credential check and Accept queue. nil leaves such requests to the
	// upgrade handler, which refuses them.
	Mount func(Admission) http.Handler
}

// Admission is what a handler mounted beside the WebSocket upgrade
// (ListenConfig.Mount) shares with it.
type Admission struct {
	// Path is the listener's carrier path; the mounted handler serves it and
	// everything below it.
	Path string
	// Verify checks a bearer token; nil when the listener serves without one.
	Verify TokenVerifier
	// ReadLimit is the listener's resolved WebSocket read limit (see
	// ListenConfig.ReadLimit): DefaultUnauthReadLimit when it serves without a
	// token, 0 for unlimited. A mounted carrier bounds its buffers by it.
	ReadLimit int64
	// MaxSessions is the listener's session limit (ListenConfig.MaxSessions,
	// resolved), which a mounted carrier sizes its own bookkeeping by.
	MaxSessions int
	// Available reports whether Acquire would succeed for source now, without
	// taking a slot.
	Available func(source string) bool
	// HoldUnauthorized claims a place among the pipes whose peers are not yet
	// authorized, reporting whether one was free; FreeUnauthorized returns it.
	// They are counted only when the listener serves without a token, and a
	// pipe frees its place when it is authorized or closes. With a token they
	// always succeed.
	HoldUnauthorized func() bool
	FreeUnauthorized func()
	// Acquire claims a session slot for a peer at source (see SourceOf),
	// reporting whether one was free. Release returns it.
	Acquire func(source string) bool
	Release func(source string)
	// RaiseBuffers raises the socket buffers of the connection a request
	// arrived on to an authorized pipe's (see
	// ListenConfig.UnauthorizedSocketBuffer); a mounted carrier calls it for
	// each request of a session whose peer is authorized. It does nothing
	// when the buffers are left alone, and after the first call for a
	// connection.
	RaiseBuffers func(ctx context.Context)
	// Admit, Screen and Rejected are the listener's (see ListenConfig); each
	// may be nil.
	Admit    func(remote string) (Ticket, error)
	Screen   func(remote string) error
	Rejected func(remote string, why Rejection)
	// Pressure is the listener's: a mounted carrier refusing for capacity
	// sends the Retry-After it gives (RetryAfterFor).
	Pressure *Pressure
	// Deliver hands an established pipe to Accept, blocking until it is taken.
	// It fails, and the caller still owns the pipe, when the listener is
	// closing or ctx ends first.
	Deliver func(ctx context.Context, c net.Conn) error
	// Done is closed when the listener closes.
	Done <-chan struct{}
}

// Ticket is a pipe's admission, as ListenConfig.Admit issued it. The listener,
// or the carrier mounted on it, reports the pipe's progress to it.
type Ticket interface {
	// Authorized is called once the pipe's peer is authorized: its token was
	// verified, or a command over the pipe was (carrier.AuthorizePipe).
	Authorized()
	// Done is called once the pipe has closed, or was refused after it was
	// admitted.
	Done()
}

// Ticketed is a pipe that carries the Ticket it was admitted with. Ticket is
// nil when the listener has no Admit.
type Ticketed interface {
	Ticket() Ticket
}

// Rejection is why a carrier request was refused for its credential or its
// form.
type Rejection int

const (
	// RejectBadToken: the request presented a token the verifier refused.
	RejectBadToken Rejection = iota + 1
	// RejectNoToken: a carrier request -- a WebSocket upgrade, or a
	// well-formed SYN -- without the token the listener requires.
	RejectNoToken
	// RejectNotCarrier: a request on the carrier path that is not a carrier
	// request: a malformed SYN, or neither a token nor an upgrade where a
	// token is required.
	RejectNotCarrier
	// RejectTooLarge: from a peer not yet authorized, a WebSocket message
	// over the read limit or an HTTPS carrier request body over the body
	// limit. The pipe or request is refused.
	RejectTooLarge
)

func (r Rejection) String() string {
	switch r {
	case RejectBadToken:
		return "bad_token"
	case RejectNoToken:
		return "no_token"
	case RejectNotCarrier:
		return "not_carrier"
	case RejectTooLarge:
		return "too_large"
	}
	return fmt.Sprintf("rejection(%d)", int(r))
}

// Socket buffer sizes for a listener serving without a token (see
// ListenConfig.UnauthorizedSocketBuffer). The authorized size is final: on
// Linux, setting a buffer turns off the kernel's autotuning of it, and the
// kernel caps it at net.core.rmem_max / wmem_max.
const (
	DefaultUnauthorizedSocketBuffer = 32 << 10
	DefaultAuthorizedSocketBuffer   = 4 << 20
)

// setSocketBuffer is ListenConfig.SetSocketBuffer's default.
func setSocketBuffer(c net.Conn, size int) {
	b, ok := c.(interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	})
	if !ok {
		return
	}
	_ = b.SetReadBuffer(size)
	_ = b.SetWriteBuffer(size)
}

// bufListener starts each accepted connection with small socket buffers.
type bufListener struct {
	net.Listener
	small, large int
	set          func(net.Conn, int)
}

func (l *bufListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.set(c, l.small)
	return &bufConn{Conn: c, large: l.large, set: l.set}, nil
}

// bufConn is an accepted connection whose buffers are raised once, when a
// pipe on it is authorized.
type bufConn struct {
	net.Conn
	large  int
	set    func(net.Conn, int)
	raised atomic.Bool
}

func (c *bufConn) raise() {
	if c.raised.CompareAndSwap(false, true) {
		c.set(c.Conn, c.large)
	}
}

// connKey is the request-context key for the connection a request arrived on.
type connKey struct{}

// raiseBuffers raises the buffers of the connection ctx's request arrived on.
func raiseBuffers(ctx context.Context) {
	c, _ := ctx.Value(connKey{}).(net.Conn)
	if tc, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = tc.NetConn() // a *tls.Conn
	}
	if bc, ok := c.(*bufConn); ok {
		bc.raise()
	}
}

// DefaultRetryAfter is the Retry-After sent with a refusal that names no
// value of its own.
const DefaultRetryAfter = time.Second

// MaxRetryAfter caps the Retry-After the listener sends.
const MaxRetryAfter = time.Hour

// Busy reports whether err (or an error it wraps) is a refusal for capacity,
// through a Busy() bool method.
func Busy(err error) bool {
	var b interface{ Busy() bool }
	return errors.As(err, &b) && b.Busy()
}

// RetryAfterFor is the Retry-After for a refusal with err: for a refusal for
// capacity (Busy), the one p gives as it counts the refusal; otherwise
// RetryAfterOf.
func RetryAfterFor(p *Pressure, err error) time.Duration {
	if Busy(err) {
		return p.Refuse()
	}
	return RetryAfterOf(err)
}

// RetryAfterOf is how long a peer refused with err should wait: the value
// err (or an error it wraps) gives through a RetryAfter() time.Duration
// method, or DefaultRetryAfter.
func RetryAfterOf(err error) time.Duration {
	var ra interface{ RetryAfter() time.Duration }
	if errors.As(err, &ra) {
		if d := ra.RetryAfter(); d > 0 {
			return d
		}
	}
	return DefaultRetryAfter
}

// ParseRetryAfter reads a Retry-After given in seconds, as the carrier
// listener sends it, capped at MaxRetryAfter; 0 when there is none.
func ParseRetryAfter(h http.Header) time.Duration {
	secs, err := strconv.ParseInt(strings.TrimSpace(h.Get("Retry-After")), 10, 64)
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(min(secs, int64(MaxRetryAfter/time.Second))) * time.Second
}

// SetRetryAfter sets a response's Retry-After to d in whole seconds, rounded
// up, between one second and MaxRetryAfter.
func SetRetryAfter(h http.Header, d time.Duration) {
	d = min(max(d, time.Second), MaxRetryAfter)
	secs := int64((d + time.Second - 1) / time.Second)
	h.Set("Retry-After", strconv.FormatInt(secs, 10))
}

// AdmitPipe runs admit (which may be nil) for a pipe from remote. A mounted
// carrier uses it with its Admission's Admit.
func AdmitPipe(admit func(string) (Ticket, error), remote string) (*PipeTicket, error) {
	if admit == nil {
		return &PipeTicket{}, nil
	}
	t, err := admit(remote)
	if err != nil {
		return nil, err
	}
	return &PipeTicket{t: t}, nil
}

// PipeTicket is a pipe's admission as a transport holds it: Authorized and
// Done each reach the Ticket Admit issued at most once, and Authorized not
// after Done.
type PipeTicket struct {
	t          Ticket // nil when there was no Admit
	mu         sync.Mutex
	authorized bool
	done       bool
}

func (p *PipeTicket) Authorized() {
	p.mu.Lock()
	call := !p.authorized && !p.done && p.t != nil
	p.authorized = true
	p.mu.Unlock()
	if call {
		p.t.Authorized()
	}
}

func (p *PipeTicket) Done() {
	p.mu.Lock()
	call := !p.done && p.t != nil
	p.done = true
	p.mu.Unlock()
	if call {
		p.t.Done()
	}
}

// Ticket is the Ticket Admit issued, or nil when there was no Admit.
func (p *PipeTicket) Ticket() Ticket { return p.t }

// Budget is a Ticket that also counts the bytes its pipe's transport holds
// for the pipe until its peer is authorized: Reserve before a buffer grows,
// refused with an error to refuse the bytes, and Release once they are no
// longer held. Release never needs to match a Reserve exactly: a Ticket
// counts nothing once its pipe is authorized or done, and never below zero.
type Budget interface {
	Reserve(n int) error
	Release(n int)
}

// Reserve reserves n bytes from the Ticket, when it is a Budget.
func (p *PipeTicket) Reserve(n int) error {
	if b, ok := p.t.(Budget); ok {
		return b.Reserve(n)
	}
	return nil
}

// Release releases n bytes to the Ticket, when it is a Budget.
func (p *PipeTicket) Release(n int) {
	if b, ok := p.t.(Budget); ok {
		b.Release(n)
	}
}

// Accept-path limits. See docs/CARRIER_AUTH.md for why each default is what it
// is; in short, they bound what a peer can consume before it has authenticated
// anything, which for an unauthenticated upgrade is the whole of the defence.
const (
	// DefaultMaxSessions caps concurrent carrier pipes. One per inside broker,
	// so a site tunnelling more nodes than this through one outside broker must
	// raise it.
	DefaultMaxSessions = 1024
	// DefaultUnauthReadLimit bounds one inbound message when the upgrade
	// carries no credential. yamux's default stream window is 256 KiB and a
	// frame payload cannot exceed the window, so this is ample headroom while
	// still bounding per-connection buffer growth.
	DefaultUnauthReadLimit = 1 << 20
	// DefaultReadHeaderTimeout bounds how long a peer may take to send its
	// request headers.
	DefaultReadHeaderTimeout = 10 * time.Second
	// DefaultReadTimeout bounds the whole upgrade request.
	DefaultReadTimeout = 30 * time.Second
	// DefaultIdleTimeout bounds a kept-alive connection that never upgrades.
	DefaultIdleTimeout = 120 * time.Second
)

// ErrNoVerifier reports a ListenConfig that neither verifies a token nor opts
// in to serving without one.
var ErrNoVerifier = errors.New("wscarrier: ListenConfig needs Verify or AllowUnauthenticated")

// Listener accepts authenticated WebSocket connections and presents each as a
// net.Conn byte pipe. It implements net.Listener, so transport/carrier's
// MuxListener (and thus the CCB command server) runs over it unchanged.
type Listener struct {
	inner     net.Listener
	srv       *http.Server
	conns     chan net.Conn
	ctx       context.Context
	cancel    context.CancelFunc
	verify    TokenVerifier
	readLimit int64
	closeOnce sync.Once

	maxSessions  int
	maxPerSource int
	mounted      http.Handler
	mu           sync.Mutex
	sessions     int
	perSource    map[string]int

	// Pipes whose peers are not yet authorized, when serving without a token,
	// and the most there may be at once.
	unauthorized    int
	maxUnauthorized int
	// authReadLimit is the read limit once a pipe's peer is authorized.
	authReadLimit int64

	admit    func(remote string) (Ticket, error)
	rejected func(remote string, why Rejection)
	pressure *Pressure
}

// UnauthorizedLimit is how many pipes whose peers are not yet authorized a
// listener serving without a token holds at once: half its session limit, and
// at least 256. A peer is authorized a few round trips after its pipe opens,
// so this bounds a burst -- every node redialling after a broker restart --
// rather than the steady state.
func UnauthorizedLimit(maxSessions int) int { return max(256, maxSessions/2) }

// Listen starts serving the WebSocket carrier on cfg.Addr.
func Listen(cfg ListenConfig) (*Listener, error) {
	if cfg.Verify == nil && !cfg.AllowUnauthenticated {
		return nil, ErrNoVerifier
	}
	path := cfg.Path
	if path == "" {
		path = DefaultPath
	}
	readLimit := cfg.ReadLimit
	if readLimit == 0 && cfg.Verify == nil {
		readLimit = DefaultUnauthReadLimit
	}
	maxSessions := cfg.MaxSessions
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	inner := cfg.Inner
	if inner == nil {
		var err error
		if inner, err = net.Listen("tcp", cfg.Addr); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &Listener{
		inner:        inner,
		conns:        make(chan net.Conn),
		ctx:          ctx,
		cancel:       cancel,
		verify:       cfg.Verify,
		readLimit:    readLimit,
		maxSessions:  maxSessions,
		maxPerSource: cfg.MaxPerSource,
		perSource:    make(map[string]int),
		admit:        cfg.Admit,
		rejected:     cfg.Rejected,
		pressure:     cfg.Pressure,
	}
	if l.pressure == nil {
		l.pressure = NewPressure(nil)
	}
	l.maxUnauthorized = UnauthorizedLimit(maxSessions)
	if cfg.MaxUnauthorized > 0 {
		l.maxUnauthorized = cfg.MaxUnauthorized
	}
	l.authReadLimit = -1 // unlimited: an authorized peer, yamux-bounded
	if cfg.ReadLimit > 0 {
		l.authReadLimit = cfg.ReadLimit
	}
	served := inner
	if cfg.Verify == nil && cfg.UnauthorizedSocketBuffer >= 0 {
		bl := &bufListener{Listener: inner, small: cfg.UnauthorizedSocketBuffer, large: cfg.AuthorizedSocketBuffer, set: cfg.SetSocketBuffer}
		if bl.small == 0 {
			bl.small = DefaultUnauthorizedSocketBuffer
		}
		if bl.large <= 0 {
			bl.large = DefaultAuthorizedSocketBuffer
		}
		if bl.set == nil {
			bl.set = setSocketBuffer
		}
		served = bl
	}
	mux := http.NewServeMux()
	mux.HandleFunc(path, l.handle)
	if cfg.Mount != nil {
		l.mounted = cfg.Mount(Admission{
			Path:             path,
			Verify:           cfg.Verify,
			ReadLimit:        readLimit,
			MaxSessions:      maxSessions,
			Available:        l.available,
			HoldUnauthorized: l.holdUnauthorized,
			FreeUnauthorized: l.freeUnauthorized,
			Acquire:          l.acquire,
			Release:          l.release,
			Admit:            cfg.Admit,
			Screen:           cfg.Screen,
			Rejected:         cfg.Rejected,
			RaiseBuffers:     raiseBuffers,
			Pressure:         l.pressure,
			Deliver:          l.deliver,
			Done:             ctx.Done(),
		})
		// Everything below the path goes to the mounted handler. A path that
		// already ends in "/" is itself that subtree pattern, and handle
		// routes its POSTs.
		if sub := strings.TrimSuffix(path, "/") + "/"; sub != path {
			mux.Handle(sub, l.mounted)
		}
	}
	l.srv = &http.Server{
		Handler:     mux,
		TLSConfig:   cfg.TLS,
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
		ReadHeaderTimeout: orDuration(cfg.ReadHeaderTimeout, DefaultReadHeaderTimeout),
		ReadTimeout:       orDuration(cfg.ReadTimeout, DefaultReadTimeout),
		IdleTimeout:       orDuration(cfg.IdleTimeout, DefaultIdleTimeout),
	}
	go func() {
		var serveErr error
		if cfg.TLS != nil {
			serveErr = l.srv.ServeTLS(served, "", "")
		} else {
			serveErr = l.srv.Serve(served)
		}
		_ = serveErr // Serve returns on Close; nothing to do
	}()
	return l, nil
}

func (l *Listener) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(MarkerHeader, "1")
	if l.mounted != nil && r.Method == http.MethodPost {
		l.mounted.ServeHTTP(w, r)
		return
	}
	// Admission comes first, so a refused peer costs nothing more: not even
	// the token check.
	ticket, err := AdmitPipe(l.admit, r.RemoteAddr)
	if err != nil {
		SetRetryAfter(w.Header(), RetryAfterFor(l.pressure, err))
		http.Error(w, "carrier pipe refused: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	if l.verify != nil {
		token := BearerToken(r)
		if token == "" {
			ticket.Done()
			why := RejectNoToken
			if !isUpgrade(r) {
				why = RejectNotCarrier
			}
			l.reject(r, why)
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		if _, err := l.verify(r.Context(), token); err != nil {
			ticket.Done()
			l.reject(r, RejectBadToken)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	// Claim a slot before the upgrade: once the connection is hijacked there is
	// no longer an HTTP response to refuse with.
	source := SourceOf(r)
	if !l.acquire(source) {
		ticket.Done()
		SetRetryAfter(w.Header(), l.pressure.Refuse())
		http.Error(w, "too many carrier sessions", http.StatusServiceUnavailable)
		return
	}
	if !l.holdUnauthorized() {
		ticket.Done()
		l.release(source)
		SetRetryAfter(w.Header(), l.pressure.Refuse())
		http.Error(w, "too many carrier sessions not yet authorized", http.StatusServiceUnavailable)
		return
	}
	released := false
	defer func() {
		if !released {
			l.release(source)
			l.freeUnauthorized()
			ticket.Done()
		}
	}()

	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		return // Accept already wrote a response
	}
	// NetConn lifts the read limit, so it is set after.
	nc := websocket.NetConn(l.ctx, c, websocket.MessageBinary)
	wc := &connWrap{Conn: nc, ws: c, done: make(chan struct{}), release: func() { l.release(source) }, ticket: ticket,
		remote: r.RemoteAddr, rejected: l.rejected}
	if l.verify != nil {
		wc.authorized.Store(true)
		c.SetReadLimit(l.authReadLimit)
		ticket.Authorized()
	} else {
		limit := l.readLimit
		if limit == 0 {
			limit = -1
		}
		c.SetReadLimit(limit)
		ctx := r.Context()
		wc.onAuthorize = func() {
			c.SetReadLimit(l.authReadLimit)
			raiseBuffers(ctx)
		}
		wc.freeUnauthorized = l.freeUnauthorized
	}
	released = true // wc owns the slot from here
	select {
	case l.conns <- wc:
	case <-l.ctx.Done():
		_ = wc.Close()
		_ = c.Close(websocket.StatusGoingAway, "listener closing")
		return
	}
	// Keep the HTTP handler alive until the pipe is closed; returning early would
	// tear down the hijacked connection.
	select {
	case <-wc.done:
	case <-l.ctx.Done():
		_ = c.Close(websocket.StatusGoingAway, "listener closing")
	}
}

// reject reports a request refused for its credential or its form.
func (l *Listener) reject(r *http.Request, why Rejection) {
	if l.rejected != nil {
		l.rejected(r.RemoteAddr, why)
	}
}

// isUpgrade reports whether r asks for a WebSocket upgrade.
func isUpgrade(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

// deliver hands c to Accept; see Admission.Deliver.
func (l *Listener) deliver(ctx context.Context, c net.Conn) error {
	select {
	case l.conns <- c:
		return nil
	case <-l.ctx.Done():
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Accept returns the next authenticated WebSocket byte pipe.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		_ = l.srv.Close()
		_ = l.inner.Close()
	})
	return nil
}

func (l *Listener) Addr() net.Addr { return l.inner.Addr() }

// DialConfig configures the initiator (inside CCB) side.
type DialConfig struct {
	// URL is the WebSocket endpoint ("wss://host:port/ccb/tunnel").
	URL string
	// Token is the bearer token to present. If empty, TokenSource is used.
	Token string
	// TokenSource supplies the bearer token when Token is empty.
	TokenSource TokenSource
	// Unauthenticated presents no credential at all, for a server that asks for
	// none. Token and TokenSource are then ignored, so a node with no token to
	// discover still dials -- and no credential reaches a proxy on the path.
	Unauthenticated bool
	// TLS configures the client TLS (CA roots, etc.) for wss.
	TLS *tls.Config
	// Proxy selects the HTTP proxy to reach the endpoint through, in the form
	// http.Transport.Proxy takes. Nil means http.ProxyFromEnvironment, so
	// HTTPS_PROXY / NO_PROXY are honoured; NoProxy disables proxying outright.
	// A proxy is reached with CONNECT, which requires a wss:// endpoint (see
	// ResolvedProxy).
	Proxy func(*http.Request) (*url.URL, error)
	// HandshakeTimeout bounds the WebSocket upgrade (default 30s).
	HandshakeTimeout time.Duration
	// ReadLimit caps a single inbound message (default unlimited).
	ReadLimit int64
}

// Dial opens one authenticated WebSocket to the outside CCB and returns it as a
// net.Conn byte pipe. transport/carrier wraps it in a yamux client.
func Dial(ctx context.Context, cfg DialConfig) (net.Conn, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("wscarrier: DialConfig.URL is required")
	}
	var token string
	if !cfg.Unauthenticated {
		token = cfg.Token
		if token == "" && cfg.TokenSource != nil {
			t, err := cfg.TokenSource(ctx)
			if err != nil {
				return nil, fmt.Errorf("wscarrier: token source: %w", err)
			}
			token = t
		}
	}

	hdr := http.Header{}
	if token != "" {
		hdr.Set("Authorization", "Bearer "+token)
	}
	// Resolve the proxy up front: it decides the route AND rejects the
	// unsupported ws://-through-a-proxy combination before we spend a dial.
	proxyURL, err := cfg.ResolvedProxy()
	if err != nil {
		return nil, err
	}
	// Always build our own Transport (never http.DefaultTransport): the proxy and
	// the TLS roots must both be honoured, and a Transport carrying an explicit
	// TLSClientConfig does not negotiate HTTP/2, which the handshake needs
	// (RFC 8441 is not implemented here).
	httpClient := &http.Client{Transport: &http.Transport{
		TLSClientConfig: cfg.TLS,
		Proxy:           cfg.proxyFunc(),
	}}

	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout <= 0 {
		hsTimeout = 30 * time.Second
	}
	dctx, cancel := context.WithTimeout(ctx, hsTimeout)
	defer cancel()

	c, resp, err := websocket.Dial(dctx, cfg.URL, &websocket.DialOptions{
		HTTPHeader: hdr,
		HTTPClient: httpClient,
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close() // handshake response body is unused; close to satisfy the linter/net
	}
	if err != nil {
		// Name the route taken: a dial that silently went direct because a proxy
		// was not configured is otherwise indistinguishable from one the proxy
		// refused, and on a node with no route out the difference is the diagnosis.
		de := &DialError{URL: cfg.URL, Route: RouteDescription(proxyURL), Err: err}
		if resp != nil {
			de.StatusCode = resp.StatusCode
			de.FromBroker = resp.Header.Get(MarkerHeader) == "1"
			if de.StatusCode == http.StatusServiceUnavailable {
				de.RetryAfter = ParseRetryAfter(resp.Header)
			}
		}
		return nil, de
	}
	// The pipe outlives the dial context, so give NetConn its own lifetime.
	// NetConn sets the read limit to unlimited, so set ours after it.
	nc := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
	if cfg.ReadLimit != 0 {
		c.SetReadLimit(cfg.ReadLimit)
	}
	return nc, nil
}

// BearerToken extracts the token from an "Authorization: Bearer <token>" header.
func BearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) > len(p) && strings.EqualFold(h[:len(p)], p) {
		return strings.TrimSpace(h[len(p):])
	}
	return ""
}

// DialError is a failed Dial. StatusCode is the HTTP status the upgrade was
// answered with, or 0 when no response arrived; FromBroker reports whether that
// response came from a carrier listener rather than something in the path.
type DialError struct {
	URL        string
	Route      string
	StatusCode int
	FromBroker bool
	// RetryAfter is the Retry-After of a 503, whoever sent it.
	RetryAfter time.Duration
	Err        error
}

// BrokerRetryAfter is how long the broker asked this node to wait before
// dialing again: the Retry-After of a 503 the broker itself sent, or 0.
func (e *DialError) BrokerRetryAfter() time.Duration {
	if e.FromBroker && e.StatusCode == http.StatusServiceUnavailable {
		return e.RetryAfter
	}
	return 0
}

func (e *DialError) Error() string {
	if e.StatusCode == http.StatusUnauthorized {
		return fmt.Sprintf("wscarrier: dial %s (%s): unauthorized (bad or missing token)", e.URL, e.Route)
	}
	return fmt.Sprintf("wscarrier: dial %s (%s): %v", e.URL, e.Route, e.Err)
}

func (e *DialError) Unwrap() error { return e.Err }

// FailedInPath reports whether err is a Dial that something between this node
// and the broker defeated: an upgrade answered by something other than the
// broker, or a connection dropped once the upgrade request was on its way. A
// refusal from the broker itself, or a failure to reach the first hop at all,
// is not one: a different carrier to the same URL would fare no better.
func FailedInPath(err error) bool {
	var de *DialError
	if !errors.As(err, &de) {
		return false
	}
	if de.StatusCode == http.StatusUpgradeRequired {
		// The listener answers 426 only to a request that reached it without
		// its Upgrade headers, which every client sends: something in the path
		// removed them, though the broker is who answered.
		return true
	}
	if de.StatusCode != 0 {
		return de.StatusCode != http.StatusSwitchingProtocols && !de.FromBroker
	}
	return errors.Is(de.Err, syscall.ECONNRESET) || errors.Is(de.Err, io.EOF) || errors.Is(de.Err, io.ErrUnexpectedEOF)
}

// connWrap makes closing the pipe unblock the HTTP handler that owns it, and
// returns the pipe's admission slot.
type connWrap struct {
	net.Conn
	ws      *websocket.Conn
	done    chan struct{}
	release func()
	once    sync.Once

	ticket *PipeTicket // the pipe's admission; never nil

	authorized       atomic.Bool
	onAuthorize      func() // lifts the read limit
	unauthMu         sync.Mutex
	unauthFreed      bool
	freeUnauthorized func() // nil when the listener counts none

	// remote is the upgrade request's RemoteAddr; rejected is the
	// listener's Rejected, told once of a message over the read limit
	// while the pipe's peer is not yet authorized.
	remote      string
	rejected    func(remote string, why Rejection)
	tooBigNoted atomic.Bool
}

// Read reports a message over the read limit from a peer not yet
// authorized, which ends the pipe.
func (c *connWrap) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && errors.Is(err, websocket.ErrMessageTooBig) && !c.authorized.Load() &&
		c.rejected != nil && c.tooBigNoted.CompareAndSwap(false, true) {
		c.rejected(c.remote, RejectTooLarge)
	}
	return n, err
}

func (c *connWrap) Close() error {
	c.once.Do(func() {
		close(c.done)
		if c.release != nil {
			c.release()
		}
		c.freeUnauthorizedOnce()
		if c.ticket != nil {
			c.ticket.Done()
		}
	})
	return c.Conn.Close()
}

// Ticket is the pipe's admission; see Ticketed.
func (c *connWrap) Ticket() Ticket {
	if c.ticket == nil {
		return nil
	}
	return c.ticket.Ticket()
}

// Authorized reports whether the pipe's peer presented a verified token.
func (c *connWrap) Authorized() bool { return c.authorized.Load() }

// Authorize lifts the pipe's read limit to an authorized peer's and frees its
// place among the pipes not yet authorized. See carrier.Authorizer.
func (c *connWrap) Authorize() {
	if !c.authorized.CompareAndSwap(false, true) {
		return
	}
	if c.onAuthorize != nil {
		c.onAuthorize()
	}
	c.freeUnauthorizedOnce()
	if c.ticket != nil {
		c.ticket.Authorized()
	}
}

func (c *connWrap) freeUnauthorizedOnce() {
	c.unauthMu.Lock()
	defer c.unauthMu.Unlock()
	if c.freeUnauthorized != nil && !c.unauthFreed {
		c.unauthFreed = true
		c.freeUnauthorized()
	}
}

// acquire takes an admission slot for a pipe from source, reporting whether one
// was available.
func (l *Listener) acquire(source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sessions >= l.maxSessions {
		return false
	}
	if l.maxPerSource > 0 && l.perSource[source] >= l.maxPerSource {
		return false
	}
	l.sessions++
	l.perSource[source]++
	return true
}

// available reports whether acquire would succeed for source now.
func (l *Listener) available(source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sessions < l.maxSessions && (l.maxPerSource <= 0 || l.perSource[source] < l.maxPerSource)
}

// holdUnauthorized takes a place among the pipes not yet authorized, when the
// listener serves without a token.
func (l *Listener) holdUnauthorized() bool {
	if l.verify != nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.unauthorized >= l.maxUnauthorized {
		return false
	}
	l.unauthorized++
	return true
}

func (l *Listener) freeUnauthorized() {
	if l.verify != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.unauthorized > 0 {
		l.unauthorized--
	}
}

// Unauthorized reports the number of pipes whose peers are not yet
// authorized, when the listener serves without a token.
func (l *Listener) Unauthorized() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.unauthorized
}

// release returns a slot taken by acquire. It is idempotent per connWrap, which
// calls it once.
func (l *Listener) release(source string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sessions > 0 {
		l.sessions--
	}
	if n := l.perSource[source]; n > 1 {
		l.perSource[source] = n - 1
	} else {
		delete(l.perSource, source)
	}
}

// Sessions reports the number of carrier pipes currently held open.
func (l *Listener) Sessions() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sessions
}

// SourceOf names the peer for per-source accounting. Behind a TLS-intercepting
// proxy every node shares one address, which is why MaxPerSource defaults off.
func SourceOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func orDuration(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

// NoProxy is a DialConfig.Proxy that disables proxying outright, overriding the
// HTTPS_PROXY environment that a nil Proxy would otherwise honour.
func NoProxy(*http.Request) (*url.URL, error) { return nil, nil }

// proxyFunc is the http.Transport.Proxy to use: the configured one, or the
// environment when unset.
//
// The environment is read per dial rather than through
// http.ProxyFromEnvironment, which resolves HTTPS_PROXY / NO_PROXY once per
// process and caches the answer forever. A daemon that is reconfigured, or a
// pilot that sets the proxy after something else has already consulted the
// environment, would otherwise keep using a stale route with nothing to show for
// it. The matching rules (including the localhost exemption) are the same.
func (cfg DialConfig) proxyFunc() func(*http.Request) (*url.URL, error) {
	if cfg.Proxy != nil {
		return cfg.Proxy
	}
	return ProxyFromEnvironment
}

// ProxyFromEnvironment resolves HTTPS_PROXY / HTTP_PROXY / NO_PROXY for each
// request, with the same matching rules (and localhost exemption) as net/http's
// function of the same name -- but without its caching: net/http resolves the
// environment once per process and keeps that answer forever, so a daemon
// reconfigured afterwards, or a pilot that sets the proxy once something else
// has already consulted the environment, would keep a stale route with nothing
// in the log to show for it.
func ProxyFromEnvironment(req *http.Request) (*url.URL, error) {
	return httpproxy.FromEnvironment().ProxyFunc()(req.URL)
}

// ResolvedProxy reports the proxy this config would dial cfg.URL through: the
// result of DialConfig.Proxy (or the environment) for the equivalent HTTP
// request, or nil for a direct dial. Callers use it to log the route a carrier
// actually took, because a dial that silently went direct looks exactly like a
// proxied one in every other respect.
//
// It also enforces the one combination that cannot work: a proxy is reached
// with CONNECT, which http.Transport issues only for an https target, so a
// plaintext ws:// endpoint through a proxy would be sent as an absolute-URI GET
// that proxies do not relay as an Upgrade. That is rejected here rather than
// failing obscurely mid-handshake.
func (cfg DialConfig) ResolvedProxy() (*url.URL, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("wscarrier: bad URL %q: %w", cfg.URL, err)
	}
	// http.Transport.Proxy is consulted with the http/https equivalent of the
	// endpoint, which is also what NO_PROXY matching sees.
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	case "http", "https":
		// already in request form
	default:
		return nil, fmt.Errorf("wscarrier: unsupported URL scheme %q in %q", u.Scheme, cfg.URL)
	}
	proxyURL, err := cfg.proxyFunc()(&http.Request{URL: u, Header: http.Header{}})
	if err != nil {
		return nil, fmt.Errorf("wscarrier: resolving proxy for %s: %w", cfg.URL, err)
	}
	if proxyURL != nil && u.Scheme == "http" {
		return nil, fmt.Errorf("wscarrier: %s cannot be reached through proxy %s: "+
			"a proxied carrier requires wss:// (the proxy is traversed with CONNECT, which is issued only for TLS endpoints)",
			cfg.URL, proxyURL.Redacted())
	}
	return proxyURL, nil
}

// RouteDescription renders a resolved proxy for a log or an error message:
// "direct" when nil, otherwise the proxy URL with any password redacted.
func RouteDescription(proxyURL *url.URL) string {
	if proxyURL == nil {
		return "direct"
	}
	return "via " + proxyURL.Redacted()
}
