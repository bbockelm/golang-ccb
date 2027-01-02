package ccbserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/htcondor/cedar/addresses"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/cmdcarrier"
	"github.com/bbockelm/golang-ccb/transport/fstun"
	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/sshcarrier"
	"github.com/bbockelm/golang-ccb/transport/sshcarrier/remotebin"
	"github.com/bbockelm/golang-ccb/transport/tcpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
	"github.com/bbockelm/golang-ccb/transport/wtcarrier"
)

// A broker address may name a non-TCP carrier instead of a "host:port" Sinful.
// The scheme selects how this broker obtains its carrier byte pipe; which role
// it then plays over that pipe -- inside (Upstream.BrokerAddr,
// OutboundNextHop) or outside (CarrierListen) -- is decided by which knob the
// address appears in, not by the scheme. See docs/TRANSPORTS.md.
//
//	fs:<absolute-dir>          filesystem carrier, e.g. fs:/gpfs/pool/ccb-tunnel
//	ws://host:port/path        WebSocket carrier (plaintext; test/dev)
//	wss://host:port/path       WebSocket carrier over TLS (production)
//	wts://host:port/path       WebTransport carrier, over UDP (falls back to wss://)
//	https://host:port/path     HTTPS request/response carrier (no Upgrade needed)
//	http://host:port/path      the same, plaintext (test/dev, or a no-CONNECT proxy)
//	tcp://host:port            raw carrier pipe over TCP (behind a tunnel)
//	cmd:<command line>         spawn a command; its stdin/stdout is the pipe
//	stdio:                     this process's own stdin/stdout is the pipe
//	ssh://[user@]host[:port]   an SSH session this broker opens itself
type carrierRef struct {
	scheme string // "fs", "ws" (ws:// and wss://), "wts", "https" (http:// and https://), "tcp", "cmd", "stdio" or "ssh"
	path   string // filesystem root for scheme "fs"
	url    string // full URL for schemes "ws", "wts" and "https"
	addr   string // host:port for scheme "tcp", host[:port] for "ssh"
	argv   string // the unparsed command line for scheme "cmd"
	user   string // login name for scheme "ssh", when the address carries one
	tls    bool   // wss (TLS)
}

// parseCarrierRef reports whether addr names a carrier, and if so parses it. A
// bare "host:port" (or shared-port) Sinful is not a carrier (ok == false) and
// keeps the default TCP path.
//
// The command line of a cmd: carrier is kept unparsed so that a carrierRef
// stays comparable (detectCarrier compares two refs for equality); it is parsed,
// and its errors reported, when the carrier is built.
func parseCarrierRef(addr string) (carrierRef, bool) {
	addr = strings.TrimSpace(addr)
	if p, ok := strings.CutPrefix(addr, "fs:"); ok {
		return carrierRef{scheme: "fs", path: p}, true
	}
	if strings.HasPrefix(addr, "wss://") {
		return carrierRef{scheme: "ws", url: addr, tls: true}, true
	}
	if strings.HasPrefix(addr, "ws://") {
		return carrierRef{scheme: "ws", url: addr}, true
	}
	if strings.HasPrefix(addr, wtcarrier.Scheme+"://") {
		return carrierRef{scheme: wtcarrier.Scheme, url: addr, tls: true}, true
	}
	if strings.HasPrefix(addr, "https://") {
		return carrierRef{scheme: "https", url: addr, tls: true}, true
	}
	if strings.HasPrefix(addr, "http://") {
		return carrierRef{scheme: "https", url: addr}, true
	}
	if a, ok := strings.CutPrefix(addr, "tcp://"); ok {
		return carrierRef{scheme: "tcp", addr: a}, true
	}
	if c, ok := strings.CutPrefix(addr, "cmd:"); ok {
		return carrierRef{scheme: "cmd", argv: strings.TrimSpace(c)}, true
	}
	if rest, ok := strings.CutPrefix(addr, "ssh://"); ok {
		user, host := "", rest
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			user, host = rest[:at], rest[at+1:]
		}
		return carrierRef{scheme: "ssh", addr: strings.Trim(host, "/"), user: user}, true
	}
	// "stdio:" and a bare "stdio" both name the inherited pipe; there is
	// nothing after the scheme to get wrong.
	if addr == "stdio:" || addr == "stdio" {
		return carrierRef{scheme: "stdio"}, true
	}
	return carrierRef{}, false
}

func isCarrier(addr string) bool {
	_, ok := parseCarrierRef(addr)
	return ok
}

// checkBrokerAddr reports an error unless addr names a broker: a carrier
// address, a sinful, or a host:port.
func checkBrokerAddr(addr string) error {
	if isCarrier(addr) {
		return nil
	}
	if strings.HasPrefix(addr, "<") {
		if info, err := addresses.ParseSinful(addr); err == nil && strings.HasSuffix(addr, ">") && info.Host != "" && info.Port != "" {
			return nil
		}
	} else if host, port, err := net.SplitHostPort(addr); err == nil && host != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			return nil
		}
	}
	return fmt.Errorf("ccbserver: %q is not a broker address (host:port, <sinful> or a carrier address)", addr)
}

// spawns reports whether this carrier obtains its pipe by running a command or
// inheriting one, rather than by binding or dialing an address. Such a carrier
// has no notion of listening, so an outside broker configured with one obtains
// its pipes through a carrier.SourceListener instead of a network listener.
func (r carrierRef) spawns() bool {
	return r.scheme == "cmd" || r.scheme == "stdio" || r.scheme == "ssh"
}

// fstunConfig builds the fstun endpoint config for a carrier ref (defaults for
// everything but the root).
func (r carrierRef) fstunConfig() fstun.Config {
	return fstun.Config{Root: r.path}
}

func (r carrierRef) describe() string {
	switch r.scheme {
	case "ws":
		return "ws:" + r.url
	case "https", wtcarrier.Scheme:
		return r.url
	case "tcp":
		return "tcp://" + r.addr
	case "cmd":
		return "cmd:" + r.argv
	case "ssh":
		if r.user != "" {
			return "ssh://" + r.user + "@" + r.addr
		}
		return "ssh://" + r.addr
	case "stdio":
		return "stdio:"
	default:
		return r.scheme + ":" + r.path
	}
}

// carrierClient is an inside CCB's single, shared link to its outside CCB over a
// carrier: one pipe with a yamux client on top. Both the upstream registration
// and every outbound proxy-connect ride it as yamux streams. The session is
// established lazily on first dial and transparently re-established if it dies,
// so cedar's own reconnect loops recover a dropped carrier.
type carrierClient struct {
	ref carrierRef
	log *slog.Logger
	src carrier.PipeSource

	// WebSocket dial parameters (scheme "ws"); unused for the others.
	// prompter answers a server that wants something only a person can give.
	prompter        sshcarrier.Prompter
	token           string
	tokenSource     func(ctx context.Context) (string, error)
	clientTLS       *tls.Config
	unauthenticated bool
	proxy           func(*http.Request) (*url.URL, error)
	keepalive       time.Duration
	pollHold        time.Duration // HTTPS carrier
	fallback        bool          // ws and wts: fall back to the HTTPS carrier
	maxStreams      int           // wts

	// wt decides between WebTransport and what it falls back to; nil unless
	// the scheme is wts.
	wt *webTransportSource

	// gate parks this carrier when a login needs a person. Never nil --
	// every construction site passes one, and the dial closure dereferences it.
	gate *carrier.HumanGate

	// exhausted is closed when the pipe source can never produce another pipe,
	// which for a stdio carrier means the parent that started this broker has
	// gone away.
	exhausted     chan struct{}
	exhaustedOnce sync.Once

	// closed is closed by close.
	closed chan struct{}

	// establishing admits one session establishment at a time; a caller
	// waiting for it gives up when its context does.
	establishing     chan struct{}
	establishingOnce sync.Once

	mu       sync.Mutex
	md       *carrier.MuxDialer
	lastPipe net.Conn
	done     bool

	// dialing counts dials under way, which closeWhenIdle waits out.
	dialing atomic.Int32

	// notBefore is when the broker's most recent Retry-After, with jitter,
	// lets a new pipe be dialed.
	paceMu    sync.Mutex
	notBefore time.Time
}

// brokerRetryAfter is how long a broker asked to be left before the next
// pipe, as a refused dial reports it.
type brokerRetryAfter interface{ BrokerRetryAfter() time.Duration }

// brokerNotBefore is when a broker said a new pipe may be dialed, as a pipe
// that failed on its refusal reports it: counted from the refusal, not from
// when the failure is noticed.
type brokerNotBefore interface{ BrokerNotBefore() time.Time }

// notePacing records that the broker asked for no new pipe before t, adding
// wscarrier.RetryJitter.
func (c *carrierClient) notePacing(t time.Time) {
	d := time.Until(t)
	if t.IsZero() || d <= 0 {
		return
	}
	nb := t.Add(wscarrier.RetryJitter(d))
	c.paceMu.Lock()
	defer c.paceMu.Unlock()
	if nb.After(c.notBefore) {
		c.notBefore = nb
	}
}

// maxBrokerRetryAfter is the longest broker Retry-After anywhere in err's
// tree: a WebSocket dial that fell back to the HTTPS carrier fails with both
// errors, and the one that carries the broker's ask may be either.
func maxBrokerRetryAfter(err error) time.Duration {
	if err == nil {
		return 0
	}
	var d time.Duration
	if ra, ok := err.(brokerRetryAfter); ok {
		d = ra.BrokerRetryAfter()
	}
	switch u := err.(type) { //nolint:errorlint // walks the tree itself, a level at a time
	case interface{ Unwrap() error }:
		d = max(d, maxBrokerRetryAfter(u.Unwrap()))
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			d = max(d, maxBrokerRetryAfter(e))
		}
	}
	return d
}

// PacedError is a session not attempted because the broker asked for no new
// pipe before NotBefore, and the caller could not wait that long.
type PacedError struct {
	Carrier   string
	NotBefore time.Time
	Err       error // the caller's context error, when it ended the wait
}

func (e *PacedError) Error() string {
	msg := fmt.Sprintf("carrier %s: the broker asked for no new session before %s", e.Carrier,
		e.NotBefore.UTC().Format(time.RFC3339))
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *PacedError) Unwrap() error { return e.Err }

// pacingWait is how long until a new pipe may be dialed.
func (c *carrierClient) pacingWait() (time.Duration, time.Time) {
	c.paceMu.Lock()
	defer c.paceMu.Unlock()
	return time.Until(c.notBefore), c.notBefore
}

// awaitPacing waits out the broker's most recent Retry-After. A caller whose
// deadline falls before it is told at once, rather than waiting to fail.
func (c *carrierClient) awaitPacing(ctx context.Context) error {
	wait, nb := c.pacingWait()
	if wait <= 0 {
		return nil
	}
	if dl, ok := ctx.Deadline(); ok && dl.Before(nb) {
		return &PacedError{Carrier: c.describe(), NotBefore: nb}
	}
	c.log.Info("waiting before opening a carrier session, as the broker asked", "carrier", c.describe(),
		"wait", wait.Round(time.Second))
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return &PacedError{Carrier: c.describe(), NotBefore: nb, Err: ctx.Err()}
	case <-c.closed:
		return net.ErrClosed
	}
}

func newCarrierClient(ref carrierRef, cfg Config, log *slog.Logger, gate *carrier.HumanGate) (*carrierClient, error) {
	c := &carrierClient{
		ref:             ref,
		log:             log,
		token:           cfg.CarrierToken,
		tokenSource:     cfg.CarrierTokenSource,
		clientTLS:       cfg.CarrierClientTLS,
		unauthenticated: cfg.CarrierUnauthenticated,
		proxy:           cfg.CarrierProxy,
		keepalive:       cfg.CarrierKeepalive,
		pollHold:        cfg.CarrierPollHold,
		fallback:        cfg.CarrierFallback,
		maxStreams:      cfg.CarrierWebTransportMaxStreams,
		exhausted:       make(chan struct{}),
		closed:          make(chan struct{}),
		gate:            gate,
	}
	src, err := c.pipeSource(cfg)
	if err != nil {
		return nil, err
	}
	c.src = src
	return c, nil
}

// pipeSource builds the inside broker's source of carrier pipes. Every carrier
// but stdio obtains a fresh pipe on demand, so a dropped carrier is rebuilt by
// the next dial; stdio has exactly one pipe and cannot.
func (c *carrierClient) pipeSource(cfg Config) (carrier.PipeSource, error) {
	label := c.describe()
	switch c.ref.scheme {
	case "fs":
		return carrier.Dialing(label, func(ctx context.Context) (net.Conn, error) {
			return fstun.Dial(ctx, c.ref.fstunConfig())
		}), nil
	case "ws":
		return c.webSocketSource(label), nil
	case wtcarrier.Scheme:
		c.wt = c.newWebTransportSource(label, cfg.CarrierWebTransportOnly)
		return c.wt, nil
	case "https":
		return carrier.Dialing(label, func(ctx context.Context) (net.Conn, error) {
			return httpcarrier.Dial(ctx, c.httpDialConfig(c.ref.url))
		}), nil
	case "tcp":
		return carrier.Dialing(label, func(ctx context.Context) (net.Conn, error) {
			return tcpcarrier.Dial(ctx, c.ref.addr)
		}), nil
	case "cmd":
		dialCfg, err := c.cmdDialConfig(cfg)
		if err != nil {
			return nil, err
		}
		return carrier.Dialing(label, func(ctx context.Context) (net.Conn, error) {
			return cmdcarrier.Dial(ctx, dialCfg)
		}), nil
	case "ssh":
		sshCfg, stage, err := c.sshConfig(cfg)
		if err != nil {
			return nil, err
		}
		return carrier.Dialing(label, func(ctx context.Context) (net.Conn, error) {
			// Read the prompter here rather than capturing it: the console is
			// attached to the client after the source is built, so a captured
			// copy would be nil and the carrier would never ask anyone.
			sshCfg := sshCfg
			sshCfg.Prompter = c.prompter
			// A carrier parked for want of a person does not dial: the server
			// would ask the same question and there would still be nobody.
			// The operator console releases the gate when one turns up.
			if st, parked := c.gate.Parked(); parked {
				return nil, fmt.Errorf("carrier %s is waiting for an operator (%v ago): %w",
					c.describe(), st.Since.Round(time.Second), st.Reason)
			}
			var conn net.Conn
			if stage != nil {
				conn, err = sshcarrier.DialStaged(ctx, sshCfg, *stage)
			} else {
				conn, err = sshcarrier.Dial(ctx, sshCfg)
			}
			if err != nil && sshcarrier.NeedsHuman(err) {
				c.gate.Park(err)
			}
			return conn, err
		}), nil
	case "stdio":
		pipe := cfg.CarrierPipe
		if pipe == nil {
			// Nothing claimed the descriptors earlier (a library embedding this
			// server, a test). Claim them now; the daemon does it sooner.
			var err error
			if pipe, err = cmdcarrier.Stdio(c.log); err != nil {
				return nil, err
			}
		}
		return carrier.OnePipe(label, pipe), nil
	default:
		return nil, fmt.Errorf("ccbserver: unknown carrier scheme %q", c.ref.scheme)
	}
}

// webSocketSource dials the WebSocket carrier, with its own fallback when that
// is on.
func (c *carrierClient) webSocketSource(label string) carrier.PipeSource {
	if c.fallback {
		return c.fallbackSource(label)
	}
	return carrier.Dialing(label, func(ctx context.Context) (net.Conn, error) {
		return wscarrier.Dial(ctx, c.wsDialConfig())
	})
}

// cmdDialConfig parses and validates the configured command line once, at
// startup, so a typo is reported before anything depends on the carrier.
func (c *carrierClient) cmdDialConfig(cfg Config) (cmdcarrier.DialConfig, error) {
	argv, err := cmdcarrier.ParseArgv(c.ref.argv)
	if err != nil {
		return cmdcarrier.DialConfig{}, fmt.Errorf("ccbserver: carrier command: %w", err)
	}
	return cmdcarrier.DialConfig{
		Argv:           argv,
		Env:            cfg.CarrierCommandEnv,
		Dir:            cfg.CarrierCommandDir,
		Logger:         c.log,
		Label:          "cmd:" + c.ref.argv,
		TerminateGrace: cfg.CarrierCommandGrace,
	}, nil
}

// sshConfig builds the SSH dial parameters, and the staging plan when a binary
// is configured. Validated here, at startup, so a missing known_hosts or an
// unreadable key is reported before anything depends on the carrier.
func (c *carrierClient) sshConfig(cfg Config) (sshcarrier.Config, *sshcarrier.StageConfig, error) {
	sc := sshcarrier.Config{
		Addr:          c.ref.addr,
		User:          c.ref.user,
		KnownHosts:    cfg.CarrierSSH.KnownHosts,
		HostKeys:      cfg.CarrierSSH.HostKeys,
		IdentityFiles: cfg.CarrierSSH.IdentityFiles,
		Agent:         cfg.CarrierSSH.Agent,
		ProxyJump:     cfg.CarrierSSH.ProxyJump,
		Command:       cfg.CarrierSSH.Command,
		HelperListen:  cfg.CarrierSSH.HelperListen,
		Logger:        c.log,
	}
	if sc.User == "" {
		sc.User = cfg.CarrierSSH.User
	}
	// A carrier that cannot verify the host it is handing the tunnel to is not
	// a carrier worth having, so this is refused rather than defaulted.
	if len(sc.KnownHosts) == 0 && len(sc.HostKeys) == 0 {
		return sshcarrier.Config{}, nil, fmt.Errorf("ccbserver: an ssh:// carrier requires CCB_CARRIER_SSH_KNOWN_HOSTS or CCB_CARRIER_SSH_HOST_KEY")
	}
	// An explicit command means the far host already has a broker and the
	// operator has said how to run it; nothing is staged.
	if sc.Command != "" && cfg.CarrierSSH.StageBinary == "" && cfg.CarrierSSH.StageBinaryDir == "" {
		return sc, nil, nil
	}
	// Otherwise stage. With neither a file nor a directory named, the only
	// source left is a build compiled into this one -- which an ordinary
	// htc-ccb does not carry. That is knowable now, so say so now rather than
	// on the first dial. Which *platforms* are carried is not knowable until
	// the far host says what it is, so that case is left to staging.
	if cfg.CarrierSSH.StageBinary == "" && cfg.CarrierSSH.StageBinaryDir == "" && !remotebin.Any() {
		return sshcarrier.Config{}, nil, fmt.Errorf(
			"ccbserver: an ssh:// carrier needs CCB_CARRIER_SSH_STAGE_BINARY, CCB_CARRIER_SSH_STAGE_BINARY_DIR or CCB_CARRIER_SSH_COMMAND (this htc-ccb carries no built-in builds to stage; one built with -tags embedremote does)")
	}
	return sc, &sshcarrier.StageConfig{
		Binary:    cfg.CarrierSSH.StageBinary,
		BinaryDir: cfg.CarrierSSH.StageBinaryDir,
		RemoteDir: cfg.CarrierSSH.RemoteDir,
		Logger:    c.log,
	}, nil
}

// wsDialConfig is the WebSocket dial parameters for this carrier, in one place
// so the dial and the route reported in logs cannot drift apart. For a
// WebTransport carrier they are those of its fallback.
func (c *carrierClient) wsDialConfig() wscarrier.DialConfig {
	return wscarrier.DialConfig{
		URL:             wtcarrier.WebSocketURL(c.ref.url),
		Token:           c.token,
		TokenSource:     c.tokenSource,
		TLS:             c.clientTLS,
		Proxy:           c.proxy,
		Unauthenticated: c.unauthenticated,
	}
}

// httpDialConfig is the HTTPS carrier's dial parameters for rawURL: this
// carrier's own URL, or for a WebSocket carrier's fallback the same endpoint
// spelled https://.
func (c *carrierClient) httpDialConfig(rawURL string) httpcarrier.DialConfig {
	return httpcarrier.DialConfig{
		URL:             rawURL,
		Token:           c.token,
		TokenSource:     c.tokenSource,
		TLS:             c.clientTLS,
		Proxy:           c.proxy,
		Unauthenticated: c.unauthenticated,
		Hold:            c.pollHold,
		// No downstream byte may wait in a held-back poll so long that a
		// keepalive ping's answer misses its wait.
		MaxStall: httpcarrier.StallBound(carrier.PingWait(c.keepalive)),
		Logger:   c.log,
	}
}

// route describes how this carrier reaches its peer -- "direct" or "via
// <proxy>" -- for the session log. An operator (and a test) otherwise cannot
// tell a proxied carrier from one that silently ignored a configured proxy and
// dialed out directly, which on a node with no route out is the whole
// diagnosis. Empty for carriers with no notion of a route.
func (c *carrierClient) route() string {
	var proxyURL *url.URL
	var err error
	switch c.ref.scheme {
	case "ws", wtcarrier.Scheme:
		proxyURL, err = c.wsDialConfig().ResolvedProxy()
	case "https":
		proxyURL, err = c.httpDialConfig(c.ref.url).ResolvedProxy()
	default:
		return ""
	}
	if err != nil {
		return "unresolved (" + err.Error() + ")"
	}
	if c.wt != nil {
		return wscarrier.RouteDescription(proxyURL) + c.wt.route()
	}
	if fs, ok := c.src.(*fallbackSource); ok && fs.fallenBack() {
		return wscarrier.RouteDescription(proxyURL) + ", over HTTPS requests (WebSocket fallback)"
	}
	return wscarrier.RouteDescription(proxyURL)
}

func (c *carrierClient) describe() string { return c.ref.describe() }

// canAskAnOperator reports whether any configured carrier has a way to put a
// question to a person. Only the embedded SSH carrier does: a cmd: carrier's
// ssh talks to its own terminal, which the broker does not have.
//
// Both roles count. An outside broker reaching into a cluster over ssh:// hits
// the same two-factor prompt as an inside broker reaching out, and its carrier
// is built by the listener rather than by detectCarrier.
func (s *Server) canAskAnOperator() bool {
	if s.carrier != nil && s.carrier.ref.scheme == "ssh" {
		return true
	}
	for _, cc := range s.hopCarriers {
		if cc.ref.scheme == "ssh" {
			return true
		}
	}
	if r, ok := parseCarrierRef(s.cfg.CarrierListen); ok && r.scheme == "ssh" {
		return true
	}
	return false
}

// Exhausted is closed when this broker's carrier can never be re-established.
// Only a stdio carrier can reach that state: its pipe came from the process
// that started this one, and when it closes there is no way to obtain another.
func (c *carrierClient) Exhausted() <-chan struct{} { return c.exhausted }

func (c *carrierClient) markExhausted() {
	c.exhaustedOnce.Do(func() { close(c.exhausted) })
}

// dial is the ccb.BrokerDialer handed to cedar: it opens a fresh logical
// connection (a yamux stream) to the outside CCB over the shared pipe,
// establishing the pipe first if needed. brokerAddr is ignored -- the carrier is
// point-to-point.
func (c *carrierClient) dial(ctx context.Context, brokerAddr string) (net.Conn, error) {
	c.dialing.Add(1)
	defer c.dialing.Add(-1)
	md, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := md.Open(ctx)
	if err != nil && c.wt != nil && md.Closed() && ctx.Err() == nil {
		// The session ended under this caller: the next may be a fallback.
		if md, err = c.session(ctx); err != nil {
			return nil, err
		}
		return md.Open(ctx)
	}
	return conn, err
}

// session returns a live yamux client session, establishing (or re-establishing)
// the underlying pipe if there is none or the previous one has died.
func (c *carrierClient) session(ctx context.Context) (*carrier.MuxDialer, error) {
	if md, err := c.liveSession(); md != nil || err != nil {
		if md != nil && c.wt != nil && c.wt.canReturn() {
			return c.returnToWebTransport(ctx, md), nil
		}
		return md, err
	}
	c.establishingOnce.Do(func() { c.establishing = make(chan struct{}, 1) })
	for {
		// Wait out the broker's Retry-After before queueing to establish,
		// so a waiting caller holds nothing another caller needs.
		if err := c.awaitPacing(ctx); err != nil {
			return nil, err
		}
		select {
		case c.establishing <- struct{}{}:
		case <-ctx.Done():
			return nil, fmt.Errorf("carrier %s: waiting for the session another caller is establishing: %w", c.describe(), ctx.Err())
		}
		// Someone else may have established it while this caller waited,
		// or been refused and told to wait.
		if md, err := c.liveSession(); md != nil || err != nil {
			<-c.establishing
			return md, err
		}
		if wait, _ := c.pacingWait(); wait > 0 {
			<-c.establishing
			continue
		}
		break
	}
	defer func() { <-c.establishing }()
	pipe, err := c.src.Pipe(ctx)
	if err != nil {
		if d := maxBrokerRetryAfter(err); d > 0 {
			c.notePacing(time.Now().Add(d))
		}
		if errors.Is(err, carrier.ErrPipeExhausted) {
			c.log.Error("the carrier pipe has closed and cannot be re-established; this broker can no longer reach its outside CCB",
				"carrier", c.describe())
			c.markExhausted()
		}
		return nil, fmt.Errorf("carrier %s: obtaining pipe: %w", c.describe(), err)
	}

	md, err := carrier.NewMuxDialerKeepalive(pipe, c.keepalive)
	if err != nil {
		_ = pipe.Close()
		return nil, fmt.Errorf("carrier %s: yamux client: %w", c.describe(), err)
	}
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		_ = md.Close()
		return nil, net.ErrClosed
	}
	c.md = md
	c.lastPipe = pipe
	c.mu.Unlock()
	attrs := []any{"carrier", c.describe()}
	if r := c.route(); r != "" {
		attrs = append(attrs, "route", r)
	}
	c.log.Info("carrier session established", attrs...)
	return md, nil
}

// liveSession returns the current session if it is live. With none it
// returns nil, nil, having discarded a dead one.
func (c *carrierClient) liveSession() (*carrier.MuxDialer, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return nil, net.ErrClosed
	}
	if c.md != nil && !c.md.Closed() {
		return c.md, nil
	}
	if c.md != nil {
		_ = c.md.Close()
		c.md = nil
		if c.wt != nil {
			c.wt.lost(c.lastPipe)
		}
		// A pipe that failed on the broker's refusal says when it may be
		// replaced.
		if nb, ok := c.lastPipe.(brokerNotBefore); ok {
			c.notePacing(nb.BrokerNotBefore())
		}
	}
	return nil, nil
}

// pipeDiagnostics describes why the underlying pipe is unhealthy, when the
// carrier is one that can say. For a cmd: carrier that is the child's exit
// status and its last stderr lines, which is the entire diagnosis for an ssh
// that was refused -- everything above the pipe sees only a closed connection.
// Empty when the carrier has nothing to add.
func (c *carrierClient) pipeDiagnostics() string {
	c.mu.Lock()
	pipe := c.lastPipe
	c.mu.Unlock()
	d, ok := pipe.(cmdcarrier.Diagnostics)
	if !ok {
		return ""
	}
	stderr := d.Stderr()
	exitErr, exited := d.Exited()
	switch {
	case exited && exitErr != nil && stderr != "":
		return fmt.Sprintf("the carrier command (%s) exited (%v); its last output was: %s", d.Program(), exitErr, stderr)
	case exited && exitErr != nil:
		return fmt.Sprintf("the carrier command (%s) exited (%v) without explaining why; run it by hand to see what it reports", d.Program(), exitErr)
	case exited:
		return fmt.Sprintf("the carrier command (%s) exited cleanly, closing the carrier", d.Program())
	case stderr != "":
		return fmt.Sprintf("the carrier command (%s) is running; its last output was: %s", d.Program(), stderr)
	default:
		return ""
	}
}

func (c *carrierClient) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.done && c.closed != nil {
		close(c.closed)
	}
	c.done = true
	if c.md != nil {
		_ = c.md.Close()
		c.md = nil
	}
	if c.src != nil {
		_ = c.src.Close()
	}
}

// detectCarriers inspects the inside-CCB knobs (the upstreams and the outbound
// next hops) for carrier schemes and returns one carrierClient per distinct
// carrier, in the order they first appear. An upstream and a next hop that
// name the same carrier share it: it is one point-to-point pipe to one
// outside CCB.
func (s *Server) detectCarriers() ([]*carrierClient, error) {
	var addrs []string
	if s.cfg.Upstream != nil {
		addrs = append(addrs, s.cfg.Upstream.brokers()...)
	}
	addrs = append(addrs, s.cfg.nextHops()...)
	var refs []carrierRef
	for _, a := range addrs {
		if r, ok := parseCarrierRef(a); ok && !slices.Contains(refs, r) {
			refs = append(refs, r)
		}
	}
	for _, r := range refs {
		// A stdio carrier is one pipe, so it can back one role. Configured on
		// both the inside and the outside knobs it would be handed to each of
		// them, and the two would interleave yamux frames on the same
		// descriptors -- a failure that looks like a corrupt peer rather than
		// a misconfiguration.
		if r.scheme == "stdio" {
			if lr, ok := parseCarrierRef(s.cfg.CarrierListen); ok && lr.scheme == "stdio" {
				return nil, fmt.Errorf("ccbserver: stdio: is configured as both this broker's carrier to its outside CCB and its CarrierListen; one inherited pipe cannot carry both roles")
			}
		}
	}
	var out []*carrierClient
	for _, r := range refs {
		// Each carrier parks on its own: one waiting for an operator does
		// not hold back another.
		cc, err := newCarrierClient(r, s.cfg, s.log, &carrier.HumanGate{})
		if err != nil {
			for _, c := range out {
				c.close()
			}
			return nil, err
		}
		out = append(out, cc)
	}
	return out, nil
}

// carrierFor returns the carrier that reaches addr, or nil when addr is not a
// carrier address.
func (s *Server) carrierFor(addr string) *carrierClient {
	r, ok := parseCarrierRef(addr)
	if !ok {
		return nil
	}
	for _, cc := range s.hopCarriers {
		if cc.ref == r {
			return cc
		}
	}
	return nil
}

// jobCarrier returns a second carrier to ref's broker for jobs' traffic, or nil
// when that is to share the first. A job proxy's connections always have one
// (Config.JobProxy, when it has no NextHop of its own); a VPN's flows use it
// with Config.VPNOwnCarrier. It is not one of hopCarriers: nothing registers
// over it.
func (s *Server) jobCarrier(ref carrierRef) (*carrierClient, error) {
	proxy := s.cfg.JobProxy != nil && s.cfg.JobProxy.NextHop == ""
	if !s.cfg.VPNOwnCarrier && !proxy {
		return nil, nil
	}
	switch ref.scheme {
	case "ws", "https", "tcp", wtcarrier.Scheme:
		cc, err := newCarrierClient(ref, s.cfg, s.log.With("for", "jobs"), &carrier.HumanGate{})
		if err == nil {
			s.jobCarriers = append(s.jobCarriers, cc)
		}
		return cc, err
	}
	s.log.Warn("jobs' traffic shares the tunnel of the broker's other connections: "+
		"only ws, wss, wts, http, https and tcp tunnels can be opened twice", "carrier", ref.describe())
	return nil, nil
}

// closeWhenIdle closes the carrier's session once it has carried no stream,
// and no dial has been under way, for idle; the next dial opens another. It
// runs until ctx ends or the carrier is closed.
func (c *carrierClient) closeWhenIdle(ctx context.Context, idle time.Duration) {
	t := time.NewTicker(min(max(idle/4, 10*time.Millisecond), 15*time.Second))
	defer t.Stop()
	var seen *carrier.MuxDialer
	var since time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.closed:
			return
		case <-t.C:
		}
		c.mu.Lock()
		md := c.md
		if md == nil || md != seen || md.Closed() || md.NumStreams() > 0 || c.dialing.Load() > 0 {
			seen, since = md, time.Now()
			c.mu.Unlock()
			continue
		}
		if time.Since(since) >= idle {
			_ = md.Close()
			c.md, seen = nil, nil
			c.log.Info("carrier session closed: idle", "carrier", c.describe(), "idle", idle)
		}
		c.mu.Unlock()
	}
}

// startCarrierListener runs an outside CCB's acceptor for inside CCBs arriving
// over a carrier: one byte pipe per inside CCB, yamux-server multiplexed into
// ordinary command streams served by the same cedar command loop as TCP.
//
// "Acceptor" is a role, not a direction. A cmd: or stdio: carrier obtains its
// pipes by running a command or inheriting one, which is how an outside broker
// reaches into a network it cannot dial into -- it runs ssh to the restricted
// side and the broker there plays the inside role over the same pipe.
func (s *Server) startCarrierListener(ctx context.Context) {
	ref, ok := parseCarrierRef(s.cfg.CarrierListen)
	if !ok {
		s.log.Error("CarrierListen is not a recognized carrier address", "value", s.cfg.CarrierListen)
		return
	}
	inner, err := s.carrierNetListener(ref)
	if err != nil {
		s.log.Error("failed to start carrier listener", "carrier", s.cfg.CarrierListen, "error", err)
		return
	}
	// WithPipeHooks is what makes a target that registers over this carrier
	// carrier-attached: one pipe gets one CCBID, so its contact nests as
	// <outside>#P#T and the broker collapses the hop locally. Without the
	// hooks the set stays empty, every registrant looks directly attached,
	// and the nesting the splice model depends on never happens.
	opts := []carrier.MuxOption{
		carrier.WithFirstStreamTimeout(s.pipeProbation()),
		carrier.WithFirstBytesTimeout(s.pipeFirstBytes()),
		carrier.WithUnauthorizedStreams(s.unauthorizedStreams()),
		carrier.WithPipeHooks(s.CarrierHooks()),
	}
	if s.pipes != nil {
		opts = append(opts, carrier.WithPreAuthBudget(pipeBudget))
	}
	ml := carrier.NewMuxListener(inner, opts...)
	go func() {
		<-ctx.Done()
		_ = ml.Close()
	}()
	go func() {
		s.log.Info("CCB carrier listener started", "carrier", ref.describe())
		if err := s.srv.Serve(ctx, ml); err != nil && ctx.Err() == nil {
			s.log.Error("carrier listener serve ended", "error", err)
		}
	}()
}

// carrierNetListener builds the underlying (pre-yamux) net.Listener for a carrier.
func (s *Server) carrierNetListener(ref carrierRef) (net.Listener, error) {
	if ref.spawns() {
		return s.spawningCarrierListener(ref)
	}
	switch ref.scheme {
	case "fs":
		return fstun.Listen(ref.fstunConfig())
	case "tcp":
		return tcpcarrier.Listen(tcpcarrier.ListenConfig{
			Addr:         ref.addr,
			MaxSessions:  s.cfg.CarrierMaxSessions,
			MaxPerSource: s.cfg.CarrierMaxPerSource,
			Logger:       s.log,
		})
	case wtcarrier.Scheme:
		return nil, fmt.Errorf("ccbserver: a WebTransport CarrierListen is a wss:// one with CarrierWebTransport set")
	case "ws", "https":
		// One listener serves both: the WebSocket upgrade, and the HTTPS
		// carrier's requests mounted beside it.
		if s.cfg.CarrierTokenVerify == nil && !s.cfg.CarrierUnauthenticated {
			return nil, fmt.Errorf("ccbserver: a WebSocket CarrierListen requires CarrierTokenVerify (or CarrierUnauthenticated)")
		}
		u, err := url.Parse(ref.url)
		if err != nil {
			return nil, fmt.Errorf("ccbserver: bad carrier URL %q: %w", ref.url, err)
		}
		if ref.tls && s.cfg.CarrierTLS == nil {
			return nil, fmt.Errorf("ccbserver: a wss:// or https:// CarrierListen requires CarrierTLS")
		}
		verify := s.cfg.CarrierTokenVerify
		if s.cfg.CarrierUnauthenticated {
			verify = nil // the knob wins over a verifier the daemon also built
		}
		var admission wscarrier.Admission
		lc := wscarrier.ListenConfig{
			Addr:                 u.Host,
			Inner:                s.cfg.CarrierInner,
			Path:                 u.Path,
			TLS:                  s.cfg.CarrierTLS,
			Verify:               verify,
			AllowUnauthenticated: s.cfg.CarrierUnauthenticated,
			MaxSessions:          s.cfg.CarrierMaxSessions,
			MaxPerSource:         s.cfg.CarrierMaxPerSource,
			MaxUnauthorized:      s.cfg.CarrierMaxUnauthorized,
			Mount: func(a wscarrier.Admission) http.Handler {
				admission = a
				h := httpcarrier.Handler(s.httpCarrierConfig(a))
				s.httpsCarrier.Store(h)
				return h
			},
		}
		if s.pipes != nil {
			lc.Admit, lc.Screen, lc.Rejected = s.pipes.admit, s.pipes.screen, s.pipes.rejected
		}
		ln, err := wscarrier.Listen(lc)
		if err != nil {
			return nil, err
		}
		if s.cfg.CarrierWebTransport {
			s.serveWebTransport(ref, ln.Addr(), admission)
		}
		return ln, nil
	default:
		return nil, fmt.Errorf("ccbserver: unknown carrier scheme %q", ref.scheme)
	}
}

// httpCarrierConfig is the HTTPS carrier's configuration, mounted on a
// listener with admission a.
func (s *Server) httpCarrierConfig(a wscarrier.Admission) httpcarrier.ServerConfig {
	if s.pipes != nil && a.Admit != nil {
		// HTTPS sessions are admitted within their source's HTTPS allowance
		// as well (carrier_https.go).
		a.Admit = s.pipes.admitHTTPS
	}
	return httpcarrier.ServerConfig{Admission: a, Logger: s.log, MaxSessions: s.cfg.CarrierHTTPSMaxSessions,
		Tight: s.limits.pendingBytesConstrain, AuthorizedBudget: s.cfg.CarrierHTTPSAuthorizedBytes}
}

// spawningCarrierListener presents a cmd: or stdio: pipe source as a listener,
// so the outside role runs over it unchanged.
func (s *Server) spawningCarrierListener(ref carrierRef) (net.Listener, error) {
	// A carrierClient is the one place that knows how to build a pipe source
	// from a ref; the outside role needs the source, not the client.
	c := &carrierClient{ref: ref, log: s.log, exhausted: make(chan struct{}), gate: s.gate, prompter: s.console}
	src, err := c.pipeSource(s.cfg)
	if err != nil {
		return nil, err
	}
	// One pipe at a time: this source produces a pipe by running a command (or
	// has exactly one to give), so MuxListener's accept loop must be made to
	// wait for the live pipe to close rather than asking for another at once.
	ln := carrier.NewSourceListener(src, s.log, carrier.Backoff{
		Initial: s.cfg.CarrierRetryInitial,
		Max:     s.cfg.CarrierRetryMax,
	}, carrier.OnePipeAtATime(),
		// Without this the loop would retry a login that needs a person on the
		// ordinary backoff, which is what the gate exists to prevent.
		carrier.WithNeedsHuman(s.gate, sshcarrier.NeedsHuman))
	return &exhaustNotifier{Listener: ln, notify: s.markCarrierExhausted}, nil
}

// exhaustNotifier reports a listener whose pipe source can never yield another
// pipe. MuxListener treats every accept error the same way -- it stops -- so the
// distinction between "down for now" and "gone for good" has to be noticed
// here, on the way past.
type exhaustNotifier struct {
	net.Listener
	notify func()
}

func (l *exhaustNotifier) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if errors.Is(err, carrier.ErrPipeExhausted) {
		l.notify()
	}
	return c, err
}

// pipeProbation resolves how long an accepted carrier pipe may sit without
// opening a logical connection. A negative value disables the check.
func (s *Server) pipeProbation() time.Duration {
	if s.cfg.CarrierPipeProbationOff {
		return -1
	}
	if s.cfg.CarrierPipeProbation > 0 {
		return s.cfg.CarrierPipeProbation
	}
	return carrier.DefaultFirstStreamTimeout
}

// pipeFirstBytes resolves how long a carrier pipe whose peer is not
// authorized on arrival may go before the broker reads the first bytes of a
// command over it. A negative value disables the check.
func (s *Server) pipeFirstBytes() time.Duration {
	if s.cfg.CarrierPipeFirstBytesOff {
		return -1
	}
	if s.cfg.CarrierPipeFirstBytes > 0 {
		return s.cfg.CarrierPipeFirstBytes
	}
	return carrier.DefaultFirstBytesTimeout
}

// unauthorizedStreams resolves the cap on the streams of a carrier pipe not
// yet authorized; 0 is no cap. With the probation off, pipes that are never
// authorized are expected (a pool whose CEDAR does not authenticate), so
// there is no cap unless one is set.
func (s *Server) unauthorizedStreams() int {
	switch {
	case s.cfg.CarrierMaxUnauthorizedStreamsOff:
		return 0
	case s.cfg.CarrierMaxUnauthorizedStreams > 0:
		return s.cfg.CarrierMaxUnauthorizedStreams
	case s.pipeProbation() < 0:
		return 0
	}
	return carrier.DefaultUnauthorizedStreams
}
