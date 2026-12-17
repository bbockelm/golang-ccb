//go:build unix

// Package vpn gives jobs a network that leaves through the broker's exit.
//
// A client -- htc-ccb-vpn, as a Docker network driver or a wrapper around one
// command -- makes a tun in a job's network namespace and hands its descriptor
// to the broker over a unix socket. The broker ends the job's TCP connections
// in a user-space IP stack of the session's own, and each becomes one outbound
// connection of the broker's (ccbserver.JobNetwork). So no packet of a job's
// crosses the carrier, where it would be TCP inside TCP, and no exit parses
// one.
//
// A session lasts as long as the client's connection to the socket. The tun is
// no guide: a descriptor of one whose namespace is gone reports nothing.
package vpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/bbockelm/golang-ccb/internal/seldom"
	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// Defaults for Config.
const (
	DefaultMaxSessions        = 256
	DefaultMaxSessionsPerUser = 128
	DefaultMaxFlows           = 256
	DefaultMaxMemory          = 2 << 30
)

// Network is where jobs' flows go: a *ccbserver.JobNetwork.
type Network interface {
	Check(ctx context.Context) (ccbserver.JobExit, error)
	Dial(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
	Relay(ctx context.Context, f ccbserver.JobFlow, accept func() (net.Conn, error)) error
	SessionStarted() (ended func())
	SessionRefused()
}

// Config configures a Server.
type Config struct {
	Network Network
	// Resolvers are the DNS servers jobs' names are looked up with, over TCP
	// from the exit. At least one is needed.
	Resolvers []netip.AddrPort
	// AllowUID reports whether a user may open sessions. Nil allows none.
	AllowUID func(uid uint32) bool
	// MaxSessions caps the sessions open at once, MaxSessionsPerUser those
	// of one user, and MaxFlows the connections open at once in one session.
	// 0 means the default.
	MaxSessions, MaxSessionsPerUser, MaxFlows int
	// MaxMemory is how many bytes the connections of all sessions may hold
	// together, at flowMemory each. 0 means the default.
	MaxMemory int64
	Logger    *slog.Logger

	openTun func(fd int) (tun, error)             // for tests
	peerUID func(c syscallConner) (uint32, error) // for tests
}

// Server serves sessions.
type Server struct {
	cfg Config
	log *slog.Logger
	dns *resolver

	memory memory

	// refused logs sessions refused, which any user who can reach the socket
	// can ask for as often as it likes.
	refused seldom.Log

	mu       sync.Mutex
	sessions int
	perUser  map[uint32]int
}

// New returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Network == nil {
		return nil, errors.New("vpn: Network is required")
	}
	if len(cfg.Resolvers) == 0 {
		return nil, errors.New("vpn: at least one resolver is required")
	}
	for p, def := range map[*int]int{&cfg.MaxSessions: DefaultMaxSessions,
		&cfg.MaxSessionsPerUser: DefaultMaxSessionsPerUser, &cfg.MaxFlows: DefaultMaxFlows} {
		if *p <= 0 {
			*p = def
		}
	}
	if cfg.MaxMemory <= 0 {
		cfg.MaxMemory = DefaultMaxMemory
	}
	if cfg.AllowUID == nil {
		cfg.AllowUID = func(uint32) bool { return false }
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.openTun == nil {
		cfg.openTun = openTun
	}
	if cfg.peerUID == nil {
		cfg.peerUID = peerUID
	}
	return &Server{cfg: cfg, log: cfg.Logger, dns: newResolver(cfg.Network.Dial, cfg.Resolvers),
		memory: memory{max: cfg.MaxMemory}, perUser: map[uint32]int{}}, nil
}

// How long a client has to send its hello, and the exit to say that it carries
// job traffic. vpnwire's clients wait for longer than both together.
const (
	helloTimeout = 5 * time.Second
	checkTimeout = 10 * time.Second
)

// Serve opens a session for each client of l until ctx ends, and returns once
// they have all ended. It closes l.
func (s *Server) Serve(ctx context.Context, l *net.UnixListener) {
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	defer func() { _ = l.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of file descriptors, say: try again shortly.
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				continue
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { _ = c.Close() }()
			s.serve(ctx, c)
		}()
	}
}

// serve runs one session.
func (s *Server) serve(ctx context.Context, c *net.UnixConn) {
	log := s.log
	uid, err := s.cfg.peerUID(c)
	if err == nil {
		log = log.With("uid", uid)
		var release func()
		if release, err = s.admit(uid); err == nil {
			defer release()
		}
	}
	var sess *session
	if err == nil {
		sess, err = s.open(ctx, c, uid)
	}
	if err != nil {
		s.cfg.Network.SessionRefused()
		s.refused.Warn(log, "vpn session refused", "error", err)
		_ = c.SetWriteDeadline(time.Now().Add(helloTimeout))
		_ = vpnwire.Answer(c, vpnwire.Plan{Error: err.Error()})
		return
	}
	defer sess.close()
	defer s.cfg.Network.SessionStarted()()
	log = log.With("session", sess.label)
	log.Info("vpn session started", "address", sess.plan.Address.String())
	start := time.Now()

	err = sess.run(ctx, c)
	log.Info("vpn session ended", "duration", time.Since(start).Round(time.Second), "reason", err,
		"flows", sess.flowsOpened.Load(), "flows_refused", sess.flowsRefused.Load())
}

// admit counts a session against the caps before anything is read from the
// client, so one that says nothing holds a place of its own user's.
func (s *Server) admit(uid uint32) (release func(), err error) {
	if !s.cfg.AllowUID(uid) {
		return nil, fmt.Errorf("user %d may not use this broker's VPN", uid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions >= s.cfg.MaxSessions {
		return nil, fmt.Errorf("%d VPN sessions are open, the most this broker allows", s.sessions)
	}
	if s.perUser[uid] >= s.cfg.MaxSessionsPerUser {
		return nil, fmt.Errorf("user %d has %d VPN sessions open, the most one user may", uid, s.perUser[uid])
	}
	s.sessions++
	s.memory.session(1)
	s.dns.session(1)
	s.perUser[uid]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.sessions--
		s.memory.session(-1)
		s.dns.session(-1)
		if s.perUser[uid]--; s.perUser[uid] == 0 {
			delete(s.perUser, uid)
		}
	}, nil
}

// open reads the client's hello and starts its stack.
func (s *Server) open(ctx context.Context, c *net.UnixConn, uid uint32) (*session, error) {
	_ = c.SetDeadline(time.Now().Add(helloTimeout))
	hello, fd, err := vpnwire.ReadHello(c)
	if err != nil {
		return nil, fmt.Errorf("reading the hello: %w", err)
	}
	t, err := s.cfg.openTun(fd)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	plan, err := hello.Plan()
	if err != nil {
		_ = t.Close()
		return nil, err
	}
	// A job without a working exit would start and find no network.
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	exit, err := s.cfg.Network.Check(cctx)
	cancel()
	if err != nil {
		_ = t.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return newSession(s, uid, clip(hello.Label), plan, t, exit.UDP)
}

// clip bounds a label, and keeps it printable.
func clip(label string) string {
	b := make([]byte, 0, 128)
	for _, r := range []byte(label) {
		if len(b) == cap(b) {
			break
		}
		if r < ' ' || r > '~' {
			r = '?'
		}
		b = append(b, r)
	}
	return string(b)
}

// Why a session ended.
var (
	errClientGone   = errors.New("the client closed its connection")
	errShuttingDown = errors.New("the broker is shutting down")
)

// run answers the client and carries the job's packets until the client goes
// away, the interface fails, or ctx ends.
func (sess *session) run(ctx context.Context, c *net.UnixConn) error {
	ended := make(chan error, 2)
	var reading sync.WaitGroup
	reading.Go(func() { ended <- sess.readPackets() })
	defer func() {
		// The stack must not be taken down under a packet being delivered.
		_ = sess.tun.Close()
		reading.Wait()
	}()
	if err := vpnwire.Answer(c, sess.plan); err != nil {
		return fmt.Errorf("answering the client: %w", err)
	}
	go func() {
		_, _ = io.Copy(io.Discard, c)
		ended <- errClientGone
	}()
	select {
	case err := <-ended:
		return err
	case <-ctx.Done():
		return errShuttingDown
	}
}
