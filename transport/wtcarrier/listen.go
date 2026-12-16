package wtcarrier

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

const (
	// handshakeIdle bounds the silence during a QUIC handshake, and so,
	// about twice over, the handshake.
	handshakeIdle = 5 * time.Second
	// sessionWait is how long a connection may exist without a session on it.
	sessionWait = 10 * time.Second
	// maxHeaderBytes bounds a request's headers; a token is a few KiB.
	maxHeaderBytes = 64 << 10

	// watchEvery is how often a connection whose peer is not yet authorized
	// is looked at.
	watchEvery = 100 * time.Millisecond
	// sessionlessBytes is what the connections without a session may cost
	// together, which sets how many there may be at once (maxSessionless). A
	// carrier has its session one round trip after its handshake. One address
	// may have half of them.
	sessionlessBytes = 512 << 20
	// maxUnauthorizedBytes is what a peer may send over a connection before
	// it is authorized: several CEDAR handshakes.
	maxUnauthorizedBytes = 1 << 20
	// maxSessionlessBytes is what it may send before it has a session.
	maxSessionlessBytes = 128 << 10
)

// errBusy refuses a connection over the limits on those without a session.
var errBusy = errors.New("wtcarrier: too many connections without a session")

// ServeConfig configures the server.
type ServeConfig struct {
	// Conn is the bound UDP socket. Serve takes it over and closes it.
	Conn net.PacketConn
	// TLS is the server's certificate: the WebSocket listener's.
	TLS *tls.Config
	// Admission is the WebSocket listener's (wscarrier.ListenConfig.Mount):
	// sessions are admitted, authorized, counted and accepted as its upgrades
	// are, and the server stops when it does.
	Admission wscarrier.Admission
	// MaxStreams is how many streams a client may have open at once; 0 is
	// DefaultMaxStreams.
	MaxStreams int
	Logger     *slog.Logger

	sessionWait time.Duration // for tests
}

// Server accepts WebTransport sessions. The pipes go to Admission.Deliver.
type Server struct {
	cfg  ServeConfig
	adm  wscarrier.Admission
	log  *slog.Logger
	tr   *quic.Transport
	ln   *quic.Listener
	wt   *webtransport.Server
	once sync.Once
	wg   sync.WaitGroup

	mu          sync.Mutex
	sessions    int            // pipes open now
	sessionless int            // connections without a session
	perSource   map[string]int // of those, by address
}

// Serve starts accepting sessions on cfg.Conn.
func Serve(cfg ServeConfig) (*Server, error) {
	if cfg.TLS == nil {
		return nil, errors.New("wtcarrier: TLS is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.sessionWait <= 0 {
		cfg.sessionWait = sessionWait
	}
	s := &Server{cfg: cfg, adm: cfg.Admission, log: cfg.Logger, perSource: make(map[string]int)}
	s.tr = &quic.Transport{
		Conn:              cfg.Conn,
		StatelessResetKey: resetKey(cfg.TLS, cfg.Conn.LocalAddr()),
		// Every client proves its address, with a Retry, before anything is
		// kept or computed for it.
		VerifySourceAddress: func(net.Addr) bool { return true },
		ConnContext:         s.admitConn,
	}
	qc := quicConfig(cfg.MaxStreams)
	qc.HandshakeIdleTimeout = handshakeIdle
	qc.MaxIdleTimeout = serverIdle
	qc.Allow0RTT = false
	mux := http.NewServeMux()
	mux.HandleFunc(s.adm.Path, s.handle)
	h3 := &http3.Server{
		Handler:        mux,
		MaxHeaderBytes: maxHeaderBytes,
		Logger:         slog.New(slog.DiscardHandler),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, guardKey{}, s.guardOf(c))
		},
	}
	s.wt = &webtransport.Server{H3: h3, Config: wtConfig()}
	// Not the early listener: a connection is handed over once its handshake
	// is complete, and there is no 0-RTT.
	ln, err := s.tr.Listen(http3.ConfigureTLSConfig(cfg.TLS), qc)
	if err != nil {
		_ = s.tr.Close()
		_ = cfg.Conn.Close()
		return nil, fmt.Errorf("wtcarrier: %w", err)
	}
	s.ln = ln
	s.wg.Add(1)
	go s.accept()
	go func() {
		<-s.adm.Done
		_ = s.Close()
	}()
	return s, nil
}

// Addr is the UDP address served.
func (s *Server) Addr() net.Addr { return s.cfg.Conn.LocalAddr() }

// Sessions is the number of WebTransport pipes open now.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions
}

// Close ends every session, telling each peer, and closes the socket.
func (s *Server) Close() error {
	s.once.Do(func() {
		_ = s.ln.Close()
		_ = s.wt.Close()
		s.wg.Wait()
		_ = s.tr.Close()
		_ = s.cfg.Conn.Close()
	})
	return nil
}

func (s *Server) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			g := s.guardOf(c)
			if g == nil {
				_ = c.CloseWithError(0, "")
				return
			}
			g.conn = c
			go g.watch(c)
			_ = s.wt.ServeQUICConn(c)
		}()
	}
}

// resetKey is the key of the tokens that tell a client its connection is
// unknown here, so that a client of a broker that crashed and was started
// again redials at once. It is derived from the certificate's private key and
// this broker's address: the same after a restart, and different at another
// broker with the same certificate. Without a key at hand it is nil, and such
// a client finds out by silence.
func resetKey(cfg *tls.Config, addr net.Addr) *quic.StatelessResetKey {
	if len(cfg.Certificates) == 0 {
		return nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(cfg.Certificates[0].PrivateKey)
	if err != nil {
		return nil
	}
	host, _ := os.Hostname()
	b, err := hkdf.Key(sha256.New, der, nil, "htc-ccb WebTransport stateless reset "+host+" "+addr.String(), 32)
	if err != nil {
		return nil
	}
	var k quic.StatelessResetKey
	copy(k[:], b)
	return &k
}

// guard is a connection from its first packet until its peer is authorized.
type guard struct {
	s      *Server
	remote string
	source string
	conn   *quic.Conn // once the handshake is complete

	mu       sync.Mutex
	counted  bool // among the connections without a session
	released bool
	pipe     *admitted // once a session is admitted
}

type guardKey struct{}

func (s *Server) guardOf(c *quic.Conn) *guard {
	g, _ := c.Context().Value(guardKey{}).(*guard)
	return g
}

// admitConn decides whether a connection is made at all: the peer's address
// is proven by now, and nothing has been computed for it. ctx ends with the
// connection, or with a handshake that fails.
func (s *Server) admitConn(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	remote := info.RemoteAddr.String()
	if s.adm.Screen != nil {
		if err := s.adm.Screen(remote); err != nil {
			return nil, err
		}
	}
	g := &guard{s: s, remote: remote, source: hostOf(remote), counted: true}
	s.mu.Lock()
	if most := s.maxSessionless(); s.sessionless >= most || s.perSource[g.source] >= max(most/2, 1) {
		s.mu.Unlock()
		return nil, errBusy
	}
	s.sessionless++
	s.perSource[g.source]++
	s.mu.Unlock()
	context.AfterFunc(ctx, g.hasSession)
	return context.WithValue(ctx, guardKey{}, g), nil
}

// hasSession gives back the connection's place among those without a session:
// it has one, or it has ended.
func (g *guard) hasSession() {
	g.mu.Lock()
	release := g.counted && !g.released
	g.released = true
	g.mu.Unlock()
	if !release {
		return
	}
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	g.s.sessionless--
	if n := g.s.perSource[g.source] - 1; n > 0 {
		g.s.perSource[g.source] = n
	} else {
		delete(g.s.perSource, g.source)
	}
}

func (g *guard) admitted() *admitted {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pipe
}

// watch holds the connection to its limits until its peer is authorized: it
// must get a session in time, send no more than maxUnauthorizedBytes, and stay
// at the address it was admitted from. What it sends is counted against its
// admission as it arrives.
func (g *guard) watch(c *quic.Conn) {
	deadline := time.NewTimer(g.s.cfg.sessionWait)
	defer deadline.Stop()
	tick := time.NewTicker(watchEvery)
	defer tick.Stop()
	var counted uint64
	for {
		select {
		case <-c.Context().Done():
			return
		case <-deadline.C:
			if g.admitted() == nil {
				_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestIncomplete), "no carrier session")
				return
			}
		case <-tick.C:
		}
		a := g.admitted()
		if a != nil && a.isAuthorized() {
			return
		}
		if c.RemoteAddr().String() != g.remote {
			g.drop(c, a, "the peer's address changed before it was authorized")
			return
		}
		got := c.ConnectionStats().BytesReceived
		limit := uint64(maxSessionlessBytes)
		if a != nil {
			limit = maxUnauthorizedBytes
			if err := a.ticket.Reserve(int(got - counted)); err != nil { //nolint:gosec // at most what arrives in watchEvery
				g.drop(c, a, "the peer's data is over a limit on what is held before it is authorized")
				return
			}
			counted = got
		}
		if got > limit {
			g.s.reject(g, wscarrier.RejectTooLarge)
			g.drop(c, a, "too much data before authorization")
			return
		}
	}
}

func (g *guard) drop(c *quic.Conn, a *admitted, why string) {
	g.s.log.Debug("WebTransport connection closed before its peer was authorized", "remote", g.remote, "reason", why)
	if a != nil {
		if p := a.pipe.Load(); p != nil {
			p.closeWith(codeClosed, why)
			return
		}
	}
	_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeExcessiveLoad), why)
}

// handle answers a request on the carrier path. It refuses in the order, and
// with the answers, of the WebSocket upgrade.
func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(wscarrier.MarkerHeader, "1")
	g, _ := r.Context().Value(guardKey{}).(*guard)
	if r.Method != http.MethodConnect || g == nil {
		http.Error(w, "this path serves WebTransport", http.StatusUpgradeRequired)
		return
	}
	adm := s.adm
	ticket, err := wscarrier.AdmitPipe(adm.Admit, g.remote)
	if err != nil {
		wscarrier.SetRetryAfter(w.Header(), wscarrier.RetryAfterFor(adm.UnauthorizedSchedule, err))
		http.Error(w, "carrier pipe refused: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	if adm.Verify != nil {
		token := wscarrier.BearerToken(r)
		if token == "" {
			ticket.Done()
			s.reject(g, wscarrier.RejectNoToken)
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		if _, err := adm.Verify(r.Context(), token); err != nil {
			ticket.Done()
			s.reject(g, wscarrier.RejectBadToken)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	source := g.source
	if !adm.Acquire(source) {
		ticket.Done()
		wscarrier.SetRetryAfter(w.Header(), adm.SessionRefused(source))
		http.Error(w, "too many carrier sessions", http.StatusServiceUnavailable)
		return
	}
	if !adm.HoldUnauthorized() {
		ticket.Done()
		adm.Release(source)
		wscarrier.SetRetryAfter(w.Header(), adm.UnauthorizedSchedule.Refuse())
		http.Error(w, "too many carrier sessions not yet authorized", http.StatusServiceUnavailable)
		return
	}
	a := &admitted{s: s, ticket: ticket, source: source, since: adm.Now()}
	a.mustAuthorize = adm.Verify == nil
	if a.mustAuthorize {
		// The streams the peer may open, whether or not it does.
		if err := ticket.Reserve(s.maxStreams() * streamCost); err != nil {
			a.closed()
			wscarrier.SetRetryAfter(w.Header(), wscarrier.RetryAfterFor(adm.UnauthorizedSchedule, err))
			http.Error(w, "carrier pipe refused: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	if !g.take(a) {
		a.closed()
		http.Error(w, "this connection has a carrier session already", http.StatusConflict)
		return
	}
	sess, err := s.wt.Upgrade(w, r)
	if err != nil {
		a.closed()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p := &Pipe{sess: sess, conn: g.conn, local: sess.LocalAddr(), remote: g.addr(), adm: a}
	s.mu.Lock()
	s.sessions++
	s.mu.Unlock()
	a.open.Store(true)
	a.pipe.Store(p)
	ticket.Established()
	if !a.mustAuthorize {
		a.authorized.Store(true)
		ticket.Authorized()
	}
	go p.answerProbes()
	if err := adm.Deliver(sess.Context(), p); err != nil {
		_ = p.Close()
	}
}

func (s *Server) maxStreams() int {
	if s.cfg.MaxStreams > 0 {
		return s.cfg.MaxStreams
	}
	return DefaultMaxStreams
}

// maxSessionless is how many connections without a session there may be.
func (s *Server) maxSessionless() int {
	return max(sessionlessBytes/((s.maxStreams()+extraStreams)*streamCost), 16)
}

func (s *Server) reject(g *guard, why wscarrier.Rejection) {
	if s.adm.Rejected != nil {
		s.adm.Rejected(g.remote, why)
	}
}

// take gives the connection its one session.
func (g *guard) take(a *admitted) bool {
	g.mu.Lock()
	if g.pipe != nil {
		g.mu.Unlock()
		return false
	}
	g.pipe = a
	g.mu.Unlock()
	g.hasSession()
	return true
}

// addr is the address the connection was admitted from.
func (g *guard) addr() net.Addr {
	if ap, err := netip.ParseAddrPort(g.remote); err == nil {
		return net.UDPAddrFromAddrPort(ap)
	}
	return &net.UDPAddr{}
}

func hostOf(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	return host
}
