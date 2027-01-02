package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	"golang.org/x/time/rate"

	"github.com/bbockelm/golang-ccb/internal/seldom"
	"github.com/bbockelm/golang-ccb/jobproxy"
	"github.com/bbockelm/golang-ccb/jobproxy/registration"
	"github.com/bbockelm/golang-ccb/transport/carrier"
)

// CommandJobProxyRegister is CCB_JOB_PROXY_REGISTER: a job wrapper on this
// host registers its job's proxy secret, and holds it for as long as the
// connection stays open.
const CommandJobProxyRegister = registration.Command

// JobProxyConfig serves the jobs on this host a SOCKS5 and HTTP CONNECT proxy
// (docs/JOB_PROXY.md).
type JobProxyConfig struct {
	// Listener is the proxy's socket, on a loopback address. The broker never
	// accepts on it: a child started by Spawn does.
	Listener *net.TCPListener
	// Spawn starts the child.
	Spawn jobproxy.SpawnFunc
	// MayRegister reports whether a local account may register a secret.
	// root never may. Nil lets nobody.
	MayRegister func(account string) bool

	// FSDir is where FS authentication of a registration puts its marker:
	// registration.FSDir of this host's configuration, which wrappers read
	// too. Empty is the broker's FS_LOCAL_DIR (Security.FSLocalDir), or
	// /tmp.
	FSDir string

	// SkipOwnerCheck accepts a client whatever account owns its connection.
	// Otherwise a client must connect from the account that registered its
	// secret, which the broker checks where it can (jobproxy.SocketOwner)
	// and refuses where it cannot.
	SkipOwnerCheck bool

	// HandshakeTimeout bounds a client's handshake with the child and the
	// wait for its handoff. Zero is jobproxy.DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration
	// MaxStreamsPerJob and MaxStreams cap the connections one credential and
	// all of them have open. Zero is 64 and 1024.
	MaxStreamsPerJob int
	MaxStreams       int
	// MaxRegistrationsPerAccount and MaxRegistrations cap the registrations
	// held at once by one account and by all. Zero is 64 and 1024.
	MaxRegistrationsPerAccount int
	MaxRegistrations           int
	// BandwidthPerJob and BandwidthTotal, in bytes per second, bound one
	// credential's connections and all of them. Zero is none.
	BandwidthPerJob Rate
	BandwidthTotal  Rate
	// AuthFailures is the rate of refused credentials past which a warning
	// is logged; refusals are answered at once. Zero is 5 a second, with a
	// burst of 20.
	AuthFailures Rate

	// NextHop, if set, is where jobs' connections go in place of the
	// broker's next hops: a sinful or a carrier address. It is reached over a
	// carrier of its own, or a TCP connection per stream, and authenticated
	// with OutboundNextHopSecurity.
	NextHop string
	// TunnelIdleTimeout closes the jobs' carrier session after it has carried
	// nothing that long. Zero is 2 minutes.
	TunnelIdleTimeout time.Duration
}

// Defaults for JobProxyConfig.
const (
	defaultJobProxyStreamsPerJob = 64
	defaultJobProxyStreams       = 1024
	defaultJobProxyRegsPerAcct   = 64
	defaultJobProxyRegs          = 1024
	defaultJobProxyTunnelIdle    = 2 * time.Minute
)

// jobProxy is the broker's side of the job proxy.
type jobProxy struct {
	s   *Server
	cfg JobProxyConfig
	log *slog.Logger

	registry jobproxy.Registry
	sup      *jobproxy.Supervisor
	port     int
	out      outboundTransport // where jobs' connections go

	streams atomic.Int64  // open now, all credentials
	total   *rate.Limiter // BandwidthTotal, or nil
	perJob  sync.Map      // *jobproxy.Credential -> *rate.Limiter, for BandwidthPerJob

	ctx     context.Context // the broker's background context, once started
	started chan struct{}

	refused seldom.Log
}

// newJobProxy checks cfg and sets up the proxy. out is the broker's outbound
// transport, which jobs' connections use unless cfg.NextHop is set.
func (s *Server) newJobProxy(cfg JobProxyConfig) (*jobProxy, error) {
	if cfg.Listener == nil || cfg.Spawn == nil {
		return nil, errors.New("ccbserver: JobProxy needs a Listener and a Spawn")
	}
	addr, ok := cfg.Listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		return nil, fmt.Errorf("ccbserver: the job proxy's listener must be on a loopback address, not %v", cfg.Listener.Addr())
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = jobproxy.DefaultHandshakeTimeout
	}
	if cfg.MaxStreamsPerJob <= 0 {
		cfg.MaxStreamsPerJob = defaultJobProxyStreamsPerJob
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = defaultJobProxyStreams
	}
	if cfg.TunnelIdleTimeout <= 0 {
		cfg.TunnelIdleTimeout = defaultJobProxyTunnelIdle
	}
	if cfg.MaxRegistrationsPerAccount <= 0 {
		cfg.MaxRegistrationsPerAccount = defaultJobProxyRegsPerAcct
	}
	if cfg.MaxRegistrations <= 0 {
		cfg.MaxRegistrations = defaultJobProxyRegs
	}
	if !cfg.AuthFailures.Limited() {
		cfg.AuthFailures = Rate{PerSecond: 5, Burst: 20}
	}
	jp := &jobProxy{s: s, cfg: cfg, log: s.log.With("for", "job proxy"), port: addr.Port, started: make(chan struct{})}
	jp.registry.MaxPerAccount, jp.registry.MaxTotal = cfg.MaxRegistrationsPerAccount, cfg.MaxRegistrations
	if cfg.BandwidthTotal.Limited() {
		jp.total = rate.NewLimiter(rate.Limit(cfg.BandwidthTotal.PerSecond), cfg.BandwidthTotal.byteBurst())
	}
	sup, err := jobproxy.NewSupervisor(jobproxy.SupervisorConfig{
		Listener:         cfg.Listener,
		Handler:          jp,
		Spawn:            cfg.Spawn,
		HandshakeTimeout: cfg.HandshakeTimeout,
		AuthFailures:     rate.NewLimiter(rate.Limit(cfg.AuthFailures.PerSecond), cfg.AuthFailures.opBurst()),
		SkipOwnerCheck:   cfg.SkipOwnerCheck,
		Logger:           jp.log,
	})
	if err != nil {
		return nil, err
	}
	jp.sup = sup
	return jp, nil
}

// setUpJobProxy sets up the job proxy, and the policy for job proxies'
// connections when this broker is their exit. It runs once the outbound
// transport is chosen.
func (s *Server) setUpJobProxy() error {
	cfg := s.cfg
	if cfg.JobProxyExit {
		s.jobProxyExit = &jobProxyPolicy{allow: cfg.JobProxyTargetAllowlist, all: len(cfg.JobProxyTargetAllowlist) == 0,
			exit: &s.jobExit, wildcardPrivate: cfg.JobProxyWildcardPrivate}
	}
	if cfg.JobProxy == nil {
		return nil
	}
	jp, err := s.newJobProxy(*cfg.JobProxy)
	if err != nil {
		return err
	}
	s.jobProxy = jp
	return jp.transport()
}

// transport chooses where jobs' connections go: NextHop over a carrier or TCP
// of its own, or else the broker's outbound transport.
func (jp *jobProxy) transport() error {
	s, hop := jp.s, jp.cfg.NextHop
	if hop == "" {
		jp.out = s.outbound
		return nil
	}
	if err := checkBrokerAddr(hop); err != nil {
		return fmt.Errorf("job proxy next hop: %w", err)
	}
	if s.cfg.OutboundNextHopSecurity == nil {
		return errors.New("ccbserver: OutboundNextHopSecurity is required for the job proxy's next hop")
	}
	nt := &nextHopTransport{
		broker:  hop,
		sec:     nextHopSecurity(s.cfg.OutboundNextHopSecurity, s.cfg.Tracing),
		timeout: s.cfg.RequestTimeout,
	}
	if r, ok := parseCarrierRef(hop); ok {
		switch r.scheme {
		case "cmd", "stdio", "ssh", "fs":
			return fmt.Errorf("ccbserver: the job proxy's next hop %s cannot be a %s: carrier", hop, r.scheme)
		}
		cc, err := newCarrierClient(r, s.cfg, s.log.With("for", "jobs"), &carrier.HumanGate{})
		if err != nil {
			return err
		}
		s.jobCarriers = append(s.jobCarriers, cc)
		nt.dial = cc.dial
	}
	jp.out = nt
	return nil
}

func (jp *jobProxy) start(ctx context.Context) {
	jp.ctx = ctx
	close(jp.started)
	go func() {
		if err := jp.sup.Run(ctx); err != nil {
			jp.log.Error("the job proxy stopped", "error", err)
		}
	}()
}

// relayContext is the context a job's connection is relayed under: the
// broker's, once it has started.
func (jp *jobProxy) relayContext() context.Context {
	select {
	case <-jp.started:
		return jp.ctx
	default:
		return context.Background()
	}
}

// handleJobProxyRegister serves CCB_JOB_PROXY_REGISTER. The peer must have
// authenticated with FS in this handshake, which proves the local account it
// runs as; the secret stays registered until the connection closes.
func (s *Server) handleJobProxyRegister(ctx context.Context, c *cedarserver.Conn) error {
	jp := s.jobProxy
	n := c.Negotiation
	if n == nil || !n.Authentication || n.SessionResumed || n.NegotiatedAuth != security.AuthFS || n.AuthenticatedUser == "" {
		s.log.Warn("job proxy registration refused: not authenticated by FS in this handshake", "remote", c.RemoteAddr)
		return s.replyFailure(ctx, c, "a job proxy registration must authenticate with FS")
	}
	account, _, _ := strings.Cut(n.AuthenticatedUser, "@")
	if account == "" || account == "root" || jp.cfg.MayRegister == nil || !jp.cfg.MayRegister(account) {
		s.log.Warn("job proxy registration refused: the account may not register", "account", account)
		return s.replyFailure(ctx, c, "account "+account+" may not register a job proxy secret")
	}
	actx, cancel := context.WithTimeout(ctx, proxyAdTimeout)
	ad, err := ccb.ReadControlAd(actx, c.Stream)
	cancel()
	if err != nil {
		return fmt.Errorf("job proxy registration: reading ad: %w", err)
	}
	jobID := ccb.AdString(ad, registration.AttrGlobalJobID)
	if !validJobID(jobID) {
		s.log.Warn("job proxy registration refused: a GlobalJobId that is not printable ASCII of at most 256 bytes",
			"account", account, "length", len(jobID))
		return s.replyFailure(ctx, c, "GlobalJobId must be printable ASCII, without spaces, of at most 256 bytes")
	}
	// cedar's FS authentication gives the marker owner's name, not its id;
	// the id is looked up again here.
	uid, err := accountUID(account)
	if err != nil {
		s.log.Warn("job proxy registration refused: the account has no user id", "account", account, "error", err)
		return s.replyFailure(ctx, c, "account "+account+" has no user id on this host")
	}
	if uid == 0 {
		// The owner check refuses every connection of root's.
		s.log.Warn("job proxy registration refused: the account is root's", "account", account)
		return s.replyFailure(ctx, c, "account "+account+" has user id 0")
	}
	cred, release, err := jp.registry.Register([]byte(ccb.AdString(ad, registration.AttrSecret)), account, uid, jobID)
	if err != nil {
		s.log.Warn("job proxy registration refused", "account", account, "job", jobID, "error", err)
		return s.replyFailure(ctx, c, err.Error())
	}
	defer release()
	if err := ccb.WriteControlAd(ctx, c.Stream, ccb.NewAd(map[string]any{
		ccb.AttrResult:        true,
		registration.AttrPort: jp.port,
	})); err != nil {
		return err
	}
	c.FinishTrace()
	jp.log.Info("job proxy secret registered", "account", account, "job", cred.JobID)
	conn := c.Stream.GetConnection()
	_ = conn.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// The wrapper sends nothing more: a read returns when it closes.
	_, _ = conn.Read(make([]byte, 1))
	jp.log.Info("job proxy registration closed", "account", account, "job", cred.JobID)
	return nil
}

// accountUID is the user id of a local account.
func accountUID(account string) (int, error) {
	u, err := user.Lookup(account)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

// validJobID reports whether id, a GlobalJobId a wrapper sent, may be logged
// and journaled as it is: at most 256 bytes of printable ASCII without
// spaces. Empty is allowed.
func validJobID(id string) bool {
	if len(id) > 256 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] <= ' ' || id[i] > '~' {
			return false
		}
	}
	return true
}

// jobProxySecurity is the security policy for CCB_JOB_PROXY_REGISTER: that
// of the broker, with FS the only method.
func (s *Server) jobProxySecurity() *security.SecurityConfig {
	cfg := *s.cfg.Security
	if dir := s.jobProxy.cfg.FSDir; dir != "" {
		cfg.FSLocalDir = dir
	}
	cfg.AuthMethods = []security.AuthMethod{security.AuthFS}
	cfg.Authentication = security.SecurityRequired
	if cfg.Encryption == security.SecurityRequired {
		cfg.Encryption = security.SecurityOptional // FS makes no key
	}
	if cfg.Integrity == security.SecurityRequired {
		cfg.Integrity = security.SecurityOptional
	}
	return &cfg
}

// InstallJobProxySecurity makes the command server cs negotiate
// CCB_JOB_PROXY_REGISTER with FS alone, over whatever policy it has now. A
// caller that replaces cs.SecurityConfigForCommand calls it again after.
func (s *Server) InstallJobProxySecurity(cs *cedarserver.Server) {
	if s.jobProxy == nil {
		return
	}
	next := cs.SecurityConfigForCommand
	fs := s.jobProxySecurity()
	cs.SecurityConfigForCommand = func(cmd int) *security.SecurityConfig {
		if cmd == CommandJobProxyRegister {
			return fs
		}
		if next != nil {
			return next(cmd)
		}
		return nil
	}
}

// JobProxyRegistrations reports how many job proxy secrets are registered.
func (s *Server) JobProxyRegistrations() int {
	if s.jobProxy == nil {
		return 0
	}
	return s.jobProxy.registry.Len()
}

// JobProxyChildren reports how many job proxy children have been started.
func (s *Server) JobProxyChildren() int {
	if s.jobProxy == nil {
		return 0
	}
	return s.jobProxy.sup.Spawned()
}

// Check implements jobproxy.Handler.
func (jp *jobProxy) Check(secret []byte) jobproxy.Code {
	if jp.registry.Lookup(secret) == nil {
		return jobproxy.CodeBadCredential
	}
	return jobproxy.CodeOK
}

// Owner implements jobproxy.Handler.
func (jp *jobProxy) Owner(secret []byte) (int, bool) {
	if c := jp.registry.Lookup(secret); c != nil {
		return c.UID, true
	}
	return 0, false
}

// jobName is the name a credential's connections go to the exit under.
func jobName(c *jobproxy.Credential) string {
	if c.JobID != "" {
		return "job " + c.JobID + " (" + c.Account + ")"
	}
	return "job of " + c.Account
}

// Connect implements jobproxy.Handler.
func (jp *jobProxy) Connect(ctx context.Context, r jobproxy.Request) (jobproxy.Pending, jobproxy.Code) {
	s := jp.s
	cred := jp.registry.Lookup(r.Secret)
	if cred == nil {
		return nil, jobproxy.CodeBadCredential
	}
	target := jobProxyTarget(r.Host, r.Port)
	name := jobName(cred)
	var rt requestTrace
	ctx = s.traceRequest(ctx, OpJobFlow, nil, &rt)
	defer rt.end(TraceError)
	rt.jobProxy(cred, name, target)
	log := jp.log.With("job", name, "target", target, "protocol", r.Proto.String())

	held := []func(){}
	undo := func() {
		for _, f := range held {
			f()
		}
	}
	if n := cred.Streams.Add(1); n > int64(jp.cfg.MaxStreamsPerJob) {
		cred.Streams.Add(-1)
		rt.limited(&LimitError{What: "job proxy connections", Scope: "per-job", Source: name,
			Limit: fmt.Sprintf("%d at once", jp.cfg.MaxStreamsPerJob), AtCap: true})
		jp.refused.Warn(jp.log, "a job is at CCB_JOB_PROXY_MAX_STREAMS_PER_JOB", "job", name)
		return nil, jobproxy.CodeLimited
	}
	held = append(held, func() { cred.Streams.Add(-1) })
	if n := jp.streams.Add(1); n > int64(jp.cfg.MaxStreams) {
		jp.streams.Add(-1)
		undo()
		rt.limited(&LimitError{What: "job proxy connections", Scope: "broker-wide",
			Limit: fmt.Sprintf("%d at once", jp.cfg.MaxStreams), AtCap: true})
		jp.refused.Warn(jp.log, "the job proxy is at CCB_JOB_PROXY_MAX_STREAMS")
		return nil, jobproxy.CodeLimited
	}
	held = append(held, func() { jp.streams.Add(-1) })

	// A job has no address the limits know; its connections count as a
	// job's, under its account.
	ep := endpoint{noSource: true}.forJobOf("job proxy " + cred.Account)
	if err := s.limits.take(ctx, kindProxyConnect, s.maxWait(), ep); err != nil {
		undo()
		rt.limited(err)
		return nil, jobproxy.CodeLimited
	}
	releaseSplice, err := s.limits.acquire(kindSplices, ep)
	if err != nil {
		undo()
		rt.limited(err)
		return nil, jobproxy.CodeLimited
	}
	held = append(held, releaseSplice)

	_, direct := jp.out.(*tcpDirectTransport)
	rt.result().Transport = TransportNextHop
	if direct {
		rt.result().Transport = TransportDirect
	}
	start := time.Now()
	conn, err := jp.out.connect(withJobName(ctx, name), target, s.outboundTTL())
	rt.result().Dial = time.Since(start)
	if err == nil && cred.Context().Err() != nil {
		// Revoked while the connection was made.
		reset(conn)
		undo()
		rt.end(TraceError)
		return nil, jobproxy.CodeBadCredential
	}
	if err != nil {
		undo()
		code := jobProxyCode(err)
		rt.result().targetRefused = code == jobproxy.CodeNotAllowed
		rt.end(TraceUnreachable)
		log.Debug("job proxy connection failed", "via", jp.out.describe(), "error", err)
		return nil, code
	}
	rt.end(TraceOK)
	log.Debug("job proxy connection open", "via", jp.out.describe())
	return &jobProxyConn{jp: jp, cred: cred, ep: ep, target: conn, release: undo, log: log}, jobproxy.CodeOK
}

// jobProxyCode is the answer for a connection that could not be made.
func jobProxyCode(err error) jobproxy.Code {
	var le *LimitError
	if errors.As(err, &le) {
		return jobproxy.CodeLimited
	}
	if errors.As(err, new(targetRefused)) {
		return jobproxy.CodeNotAllowed
	}
	// A refusal further on arrives as the far broker's words.
	msg := err.Error()
	for _, refused := range []string{"job traffic to ", "job proxy traffic", "bad job target", "not permitted to send jobs' traffic"} {
		if strings.Contains(msg, refused) {
			return jobproxy.CodeNotAllowed
		}
	}
	if strings.Contains(msg, "rate limited") || strings.Contains(msg, "job proxy connections") {
		return jobproxy.CodeLimited
	}
	return jobproxy.CodeUnreachable
}

// jobProxyConn is a job's connection reached and waiting for its client.
type jobProxyConn struct {
	jp      *jobProxy
	cred    *jobproxy.Credential
	ep      endpoint
	target  net.Conn
	release func()
	log     *slog.Logger
	once    sync.Once
}

func (p *jobProxyConn) done() { p.once.Do(p.release) }

// Abandon implements jobproxy.Pending.
func (p *jobProxyConn) Abandon() {
	reset(p.target)
	p.done()
}

// Relay implements jobproxy.Pending. It ends when either side closes, the
// broker stops, or the credential is revoked.
func (p *jobProxyConn) Relay(client net.Conn, early []byte) {
	defer p.done()
	jp, s := p.jp, p.jp.s
	ctx, cancel := context.WithCancel(jp.relayContext())
	defer cancel()
	stop := context.AfterFunc(p.cred.Context(), cancel)
	defer stop()
	lims := s.limits.bandwidthFor(p.ep)
	if l := jp.jobLimiter(p.cred); l != nil {
		lims = append(lims, l)
	}
	if jp.total != nil {
		lims = append(lims, jp.total)
	}
	if len(early) > 0 {
		wctx, wcancel := context.WithTimeout(ctx, jp.cfg.HandshakeTimeout)
		err := waitBytes(wctx, lims, len(early))
		wcancel()
		if err == nil {
			err = ctx.Err() // the credential revoked, or the broker stopping
		}
		if err == nil {
			_ = p.target.SetWriteDeadline(time.Now().Add(jp.cfg.HandshakeTimeout))
			_, err = p.target.Write(early)
			_ = p.target.SetWriteDeadline(time.Time{})
		}
		if err != nil {
			reset(p.target)
			reset(client)
			return
		}
	}
	targetEp := s.limits.endpointFor(p.target.RemoteAddr())
	st := s.spliceJob(ctx, TracedRelay{Op: OpJobFlow}, p.ep, targetEp, client, p.target, lims...)
	if p.log.Enabled(ctx, slog.LevelDebug) {
		p.log.Debug("job proxy connection closed", st.LogArgs()...)
	}
}

// waitBytes waits until each of lims allows n bytes.
func waitBytes(ctx context.Context, lims []*rate.Limiter, n int) error {
	for _, l := range lims {
		if l == nil || l.Limit() == rate.Inf {
			continue
		}
		for left := n; left > 0; {
			chunk := min(left, max(l.Burst(), 1))
			if err := l.WaitN(ctx, chunk); err != nil {
				return err
			}
			left -= chunk
		}
	}
	return nil
}

// jobLimiter is cred's BandwidthPerJob limiter, shared by its connections,
// or nil.
func (jp *jobProxy) jobLimiter(cred *jobproxy.Credential) *rate.Limiter {
	bw := jp.cfg.BandwidthPerJob
	if !bw.Limited() {
		return nil
	}
	if l, ok := jp.perJob.Load(cred); ok {
		return l.(*rate.Limiter)
	}
	l, loaded := jp.perJob.LoadOrStore(cred, rate.NewLimiter(rate.Limit(bw.PerSecond), bw.byteBurst()))
	if !loaded {
		context.AfterFunc(cred.Context(), func() { jp.perJob.Delete(cred) })
	}
	return l.(*rate.Limiter)
}

// jobProxy records whose connection a request is, and where it goes.
func (rt *requestTrace) jobProxy(c *jobproxy.Credential, name, target string) {
	rt.res.jobFlow = true
	rt.remote = name
	if a := rt.audit; a != nil {
		a.actor = "account " + c.Account
		a.requested, a.name = clip(target), clip(name)
	}
}

// ParseBandwidth reads a bandwidth knob: bytes per second, with an optional
// K, M or G suffix (powers of 1024).
func ParseBandwidth(v string) (Rate, error) {
	n, err := parseRate(v, true)
	return Rate{PerSecond: n}, err
}
