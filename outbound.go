package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client/sharedport"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"

	"github.com/bbockelm/golang-ccb/transport/carrier"
)

// outboundTransport yields a connected byte pipe to a target for the proxy relay.
// It is the Stage-C seam: an exit CCB dials the target directly, an inside CCB
// forwards to a next-hop CCB. The "reach the next-hop" step is the future
// pluggable carrier (TCP now).
type outboundTransport interface {
	// connect returns a pipe carrying opaque bytes to target (a Sinful), or an
	// error whose message is safe to relay back to the requester. ttl is the
	// remaining outbound hop budget: a forwarding transport refuses at <= 0 and
	// forwards ttl-1; a direct transport ignores it (it dials, it does not forward).
	connect(ctx context.Context, target string, ttl int) (net.Conn, error)
	// describe names the transport for logging.
	describe() string
}

// tcpDirectTransport is the exit CCB: it enforces egress control (loopback
// refusal + allow-list) and dials the target directly over TCP.
type tcpDirectTransport struct{ s *Server }

func (t *tcpDirectTransport) describe() string { return "direct" }

func (t *tcpDirectTransport) connect(ctx context.Context, target string, _ int) (net.Conn, error) {
	if isJobTarget(target) {
		return t.s.connectJobTarget(ctx, target)
	}
	dialAddr, sharedPortID, err := t.s.outboundTargetAllowed(target)
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, t.s.cfg.RequestTimeout)
	defer cancel()
	// The literal-address check in outboundTargetAllowed cannot see what a
	// hostname resolves to; check the resolved address too.
	control := chainDialControl(RefuseLocalAddresses, t.s.cfg.DialControl)

	// A target behind shared port needs the SHARED_PORT_CONNECT handoff before
	// anything else crosses the connection: a bare TCP connect reaches the
	// remote condor_shared_port with nothing saying which daemon it is for, and
	// it is closed without a reply. The requester cannot do this itself -- on
	// the outbound-CCB path the client hands us the whole sinful and expects
	// the broker to reach it (CCB_TUNNELING_DESIGN.md section 5: "non-blocking
	// dial the target via the standard connect path (so the target may itself
	// be direct / shared-port / CCB-routed)").
	if sharedPortID != "" {
		spc := sharedport.NewSharedPortClient("htc-ccb outbound proxy")
		spc.DialControl = control
		st, err := spc.ConnectViaSharedPort(dctx, dialAddr, sharedPortID, t.s.cfg.RequestTimeout)
		if err != nil {
			return nil, fmt.Errorf("failed to reach target behind shared port: %w", err)
		}
		// The handoff writes and reads nothing back, so no bytes are buffered
		// above the connection: the raw socket is positioned exactly where the
		// relay needs it, with the target daemon on the other end.
		return st.GetConnection(), nil
	}

	d := net.Dialer{Control: control}
	conn, err := d.DialContext(dctx, "tcp", dialAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to dial target: %w", err)
	}
	return conn, nil
}

// nextHopTransport is an inside CCB: it forwards the request one hop by speaking
// CCB_PROXY_CONNECT to the next-hop CCB and hands back the resulting pipe. Egress
// control (allow-list) is deferred to whichever hop finally dials.
type nextHopTransport struct {
	broker  string
	sec     *security.SecurityConfig
	timeout time.Duration
	dial    ccb.BrokerDialer // non-nil ⇒ reach the next hop over a carrier, not TCP
	jobs    *carrierClient   // if set, the carrier for jobs' traffic
	// vpnOwn sends VPN flows over jobs too (Config.VPNOwnCarrier); a job
	// proxy's connections always go over it when it is set.
	vpnOwn bool
}

// nextHopSecurity is the security config for the CCB_PROXY_CONNECT handshake
// to the next-hop broker. With tracing on it sends the broker's own
// ccb.proxy_connect span in that handshake (Tracing.Inject), so the next
// broker's span is its child; cedar sends only a valid, sampled context. sec
// is copied, not changed: the caller may share it, and a TraceContext the
// caller set itself is kept.
func nextHopSecurity(sec *security.SecurityConfig, tr *Tracing) *security.SecurityConfig {
	if sec == nil || tr == nil || tr.Inject == nil || sec.TraceContext != nil {
		return sec
	}
	cp := *sec
	cp.TraceContext = tr.Inject
	return &cp
}

func (t *nextHopTransport) describe() string { return "next-hop " + t.broker }

func (t *nextHopTransport) connect(ctx context.Context, target string, ttl int) (net.Conn, error) {
	// Decrementing TTL (like TCP): the originator set it; we only decrement and
	// refuse -- so the chain length is bounded by the originator, not any broker.
	if ttl <= 0 {
		return nil, fmt.Errorf("outbound proxy TTL expired")
	}
	dial := t.dial
	var job net.Conn // the stream a job's flow is being opened on
	if dial != nil && isJobTarget(target) {
		through := t.dial
		if t.jobs != nil && (t.vpnOwn || isJobProxyTarget(target)) {
			through = t.jobs.dial
		}
		dial = func(ctx context.Context, broker string) (net.Conn, error) {
			c, err := through(ctx, broker)
			if err == nil {
				carrier.Background(c)
				job = c
			}
			return c, err
		}
	}
	// A job's connection goes under the name of the job it is for, which the
	// exit records.
	name := "ccb-inside-forwarder"
	if n := jobNameFrom(ctx); n != "" && isJobTarget(target) {
		name = n
	}
	conn, err := ccb.OutboundConnect(ctx, t.broker, target, ccb.OutboundOptions{
		Security: t.sec,
		Name:     name,
		Timeout:  t.timeout,
		Dial:     dial,
		TTL:      ttl - 1, // next hop refuses once the originator's budget is spent
	})
	if err != nil {
		if job != nil {
			reset(job) // or the next hop would go on to open the flow
		}
		return nil, fmt.Errorf("next-hop %s: %w", t.broker, err)
	}
	return conn, nil
}

// Defaults for multiHopTransport.
const (
	// defaultHopStagger caps how long an attempt through one next hop runs
	// alone before the next hop is tried alongside it. HTCondor's CCB client
	// waits DEFAULT_CEDAR_TIMEOUT (20s) for the broker's reply, so a hop that
	// is registered but hung must not hold a request for long.
	defaultHopStagger = 2 * time.Second
	// defaultHopCooldown is how long a next hop that failed, timed out or was
	// overtaken is tried after the others.
	defaultHopCooldown = 30 * time.Second
)

// multiHopTransport is an inside CCB with several next hops.
//
// A request goes to the first hop in order(). If that attempt has not
// finished after stagger, or fails, the next hop is tried alongside it, and so
// on; the first pipe wins and the other attempts are cancelled. A hop whose
// attempt failed without an answer, timed out, or was still running when
// another hop won is demoted for cooldown, so the requests after it do not wait
// on it again. A hop that answered with a refusal (the target is not allowed or
// not reachable from there) is not demoted: it is working.
type multiHopTransport struct {
	hops     []hopTransport
	up       func(addr string) bool
	stagger  time.Duration
	cooldown time.Duration
	timeout  time.Duration // bounds the whole request; 0 means none

	mu      sync.Mutex
	demoted map[string]time.Time // hop -> end of its cooldown
}

// hopTransport is one next hop of a multiHopTransport.
type hopTransport struct {
	broker string
	t      outboundTransport
}

func newMultiHopTransport(hops []hopTransport, up func(string) bool, stagger, cooldown, timeout time.Duration) *multiHopTransport {
	if stagger <= 0 {
		stagger = defaultHopStagger
	}
	if cooldown <= 0 {
		cooldown = defaultHopCooldown
	}
	return &multiHopTransport{hops: hops, up: up, stagger: stagger, cooldown: cooldown,
		timeout: timeout, demoted: map[string]time.Time{}}
}

func (t *multiHopTransport) describe() string {
	names := make([]string, len(t.hops))
	for i, h := range t.hops {
		names[i] = h.broker
	}
	return "next-hops " + strings.Join(names, ", ")
}

// order returns the hops in the order to try them: hops whose upstream
// registration is up, then demoted hops whose registration is up, then hops
// whose registration is down; configured order within each.
func (t *multiHopTransport) order() []hopTransport {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	var first, demoted, down []hopTransport
	for _, h := range t.hops {
		switch {
		case !t.up(h.broker):
			down = append(down, h)
		case now.Before(t.demoted[h.broker]):
			demoted = append(demoted, h)
		default:
			first = append(first, h)
		}
	}
	return append(append(first, demoted...), down...)
}

func (t *multiHopTransport) demote(broker string) {
	t.mu.Lock()
	t.demoted[broker] = time.Now().Add(t.cooldown)
	t.mu.Unlock()
}

func (t *multiHopTransport) restore(broker string) {
	t.mu.Lock()
	delete(t.demoted, broker)
	t.mu.Unlock()
}

// answered reports whether err is the next hop's own refusal, which means the
// hop is up and serving.
func answered(err error) bool {
	return strings.Contains(err.Error(), "failed outbound connect to")
}

type hopResult struct {
	i    int
	conn net.Conn
	err  error
}

func (t *multiHopTransport) connect(ctx context.Context, target string, ttl int) (net.Conn, error) {
	if ttl <= 0 {
		return nil, fmt.Errorf("outbound proxy TTL expired")
	}
	if t.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}
	hops := t.order()
	// Attempts run under their own context, cancelled as soon as the request
	// is decided, so a losing attempt stops rather than finishing a relay
	// for nobody. The channel holds every result, so no attempt blocks.
	actx, cancelAttempts := context.WithCancel(ctx)
	defer cancelAttempts()
	results := make(chan hopResult, len(hops))
	running := make([]bool, len(hops))
	next, pending := 0, 0
	launch := func() {
		i := next
		next++
		pending++
		running[i] = true
		go func() {
			conn, err := hops[i].t.connect(actx, target, ttl)
			results <- hopResult{i, conn, err}
		}()
	}
	// finish cancels what is still running, demotes those hops, and closes
	// any pipe a cancelled attempt still produces.
	finish := func() {
		cancelAttempts()
		for i, r := range running {
			if r {
				t.demote(hops[i].broker)
			}
		}
		if pending > 0 {
			go func(n int) {
				for ; n > 0; n-- {
					if r := <-results; r.conn != nil {
						_ = r.conn.Close()
					}
				}
			}(pending)
		}
	}

	launch()
	stagger := time.NewTimer(t.stagger)
	defer stagger.Stop()
	var errs []string
	for {
		select {
		case r := <-results:
			pending--
			running[r.i] = false
			if r.err == nil {
				t.restore(hops[r.i].broker)
				finish()
				return r.conn, nil
			}
			errs = append(errs, r.err.Error())
			if !answered(r.err) {
				t.demote(hops[r.i].broker)
			}
			if ctx.Err() != nil {
				continue // reported by the ctx.Done case
			}
			if next < len(hops) {
				launch()
				stagger.Reset(t.stagger)
			} else if pending == 0 {
				cancelAttempts()
				return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
			}
		case <-stagger.C:
			if next < len(hops) {
				launch()
				stagger.Reset(t.stagger)
			}
		case <-ctx.Done():
			finish()
			errs = append(errs, ctx.Err().Error())
			return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
		}
	}
}

// proxyAdTimeout is how long a peer that has asked for a connection may take to
// say where to. A client sends both at once.
const proxyAdTimeout = 10 * time.Second

// handleProxyConnect services CCB_PROXY_CONNECT -- CCB tunneling's outbound mode.
// An authenticated requester, authorized at DAEMON or an ADVERTISE_* level, asks the broker to dial a target
// (addressed by Sinful, not a registered CCBID) and splice. The broker validates
// the target against its allow-list, dials it, replies {Result}, then relays
// opaque bytes: it disables its own session crypto by splicing the raw sockets,
// while the requester runs a full end-to-end CEDAR handshake to the real target
// through the relay (the broker never holds the end-to-end keys).
func (s *Server) handleProxyConnect(ctx context.Context, c *cedarserver.Conn) error {
	var rtv requestTrace
	ctx = s.traceRequest(ctx, OpProxyConnect, c, &rtv)
	rt := &rtv
	defer rt.end(TraceError) // every path below that does not report its own outcome
	if err := s.authorize(c, ccb.CommandProxyConnect); err != nil {
		rt.end(TraceDenied)
		s.log.Warn("proxy-connect denied", "remote", c.RemoteAddr, "error", err)
		return s.replyFailure(ctx, c, "authorization denied")
	}
	s.notePipeAuthorized(c)
	reqEp := s.limits.endpointOf(c.Stream.GetConnection())
	if err := s.limits.take(ctx, kindProxyConnect, s.maxWait(), reqEp); err != nil {
		rt.limited(err)
		return s.replyFailure(ctx, c, err.Error())
	}
	s.activity.request(reqEp)
	// Hold the requester's side of the splice caps before dialing, so a
	// refused relay costs no connection to the target.
	releaseSplice, err := s.limits.acquire(kindSplices, reqEp)
	if err != nil {
		rt.limited(err)
		return s.replyFailure(ctx, c, err.Error())
	}
	defer func() { releaseSplice() }()
	// Cedar closes the connection of a peer that has not sent its ad by then.
	actx, cancel := context.WithTimeout(ctx, proxyAdTimeout)
	ad, err := ccb.ReadControlAd(actx, c.Stream)
	cancel()
	if err != nil {
		rt.malformed(auditUnreadable)
		return fmt.Errorf("proxy-connect: reading ad: %w", err)
	}

	target := ccb.AdString(ad, ccb.AttrMyAddress) // "address to dial" (§4.1)
	connectID := ccb.AdString(ad, ccb.AttrClaimID)
	name := ccb.AdString(ad, ccb.AttrName)
	rt.asked(target, name, "", "", false)
	if target == "" {
		rt.malformed(auditMissingTargetAddress)
		return s.replyFailure(ctx, c, "proxy-connect missing MyAddress or ClaimId")
	}
	if connectID == "" {
		rt.malformed(auditMissingClaimID)
		return s.replyFailure(ctx, c, "proxy-connect missing MyAddress or ClaimId")
	}

	job := isJobTarget(target)
	if job {
		rt.result().jobFlow = target != jobTargetCheck
		if !s.mayCarryJobs(c) {
			rt.end(TraceDenied)
			s.jobsRefused.Warn(s.log, "jobs' traffic refused: CCB_VPN_ALLOW does not name its sender",
				"remote", c.RemoteAddr, "user", c.AuthorizationUser())
			return s.replyFailure(ctx, c, "not permitted to send jobs' traffic through this broker (CCB_VPN_ALLOW)")
		}
		carrier.Background(c.Stream.GetConnection())
		// It is the jobs' limits this request counts against, not those it was
		// let in under.
		releaseSplice()
		s.limits.putBack(kindProxyConnect, reqEp)
		reqEp = reqEp.forJobOf(c.AuthorizationUser())
		if err := s.limits.take(ctx, kindProxyConnect, s.maxWait(), reqEp); err != nil {
			rt.limited(err)
			return s.replyFailure(ctx, c, err.Error())
		}
		if releaseSplice, err = s.limits.acquire(kindSplices, reqEp); err != nil {
			rt.limited(err)
			return s.replyFailure(ctx, c, err.Error())
		}
		ctx = withJobName(ctx, name)
		if _, direct := s.outbound.(*tcpDirectTransport); direct && isJobProxyTarget(target) {
			releasePipe, err := s.jobProxyPipes.take(pipeKey(c), s.cfg.JobProxyMaxStreamsPerPipe)
			if err != nil {
				rt.limited(err)
				return s.replyFailure(ctx, c, err.Error())
			}
			defer releasePipe()
		}
	}

	// Decrementing TTL (like TCP): the originator set it; intermediate brokers only
	// decrement. Fall back to our configured default when the request carries none.
	ttl := s.outboundTTL()
	if v, ok := ccb.AdInt(ad, ccb.AttrCCBTTL); ok {
		ttl = int(v)
	}

	// Reach the target via the configured transport: an exit CCB dials directly
	// (enforcing loopback refusal + allow-list), an inside CCB forwards one hop to
	// its next-hop CCB with TTL-1 (§4.3). Any failure is reported to the requester
	// and closes.
	_, direct := s.outbound.(*tcpDirectTransport)
	if direct {
		rt.result().Transport = TransportDirect
	} else {
		rt.result().Transport = TransportNextHop
	}
	dialStart := time.Now()
	s.stats.gaugeAdd(gaugeStreamingHandshakesActive, 1)
	targetConn, err := s.outbound.connect(ctx, target, ttl)
	s.stats.gaugeAdd(gaugeStreamingHandshakesActive, -1)
	rt.result().Dial = time.Since(dialStart)
	// The broker that dials a job's flow records where it went.
	jobFlow := job && direct && target != jobTargetCheck
	if jobFlow {
		s.jobDialed(rt, targetConn, err)
	}
	// Jobs choose where their flows go and how many there are, so each one
	// is not worth a line in an ordinary log.
	info, warn := slog.LevelInfo, slog.LevelWarn
	if job {
		info, warn = slog.LevelDebug, slog.LevelDebug
	}
	if err != nil {
		rt.result().targetRefused = errors.As(err, new(targetRefused))
		rt.end(TraceUnreachable)
		s.log.Log(ctx, warn, "proxy-connect target unreachable", "remote", c.RemoteAddr, "target", target,
			"via", s.outbound.describe(), "error", err)
		return s.replyFailure(ctx, c, err.Error())
	}

	if target == jobTargetCheck {
		return s.passJobExitAnswer(ctx, c, targetConn, rt)
	}

	splice, hangUp := s.splice, func(c net.Conn) { _ = c.Close() }
	if job {
		splice, hangUp = s.spliceJob, reset
	}

	// An exit CCB knows where it actually connected, so the target's network
	// is charged too: its caps and bandwidth limits protect that network from
	// the relay. A forwarding broker's connection goes to its next hop, not
	// the target; the exit that dials accounts for the target.
	eps := []endpoint{reqEp}
	if direct {
		targetEp := s.limits.endpointFor(targetConn.RemoteAddr())
		if job {
			targetEp = targetEp.forJob()
		}
		eps = append(eps, targetEp)
		// Trade the requester-only hold for one covering both ends, so a
		// splice whose ends share a class counts once there. Released first:
		// held across the acquire, it would count this splice against itself.
		releaseSplice()
		both, err := s.limits.acquire(kindSplices, eps...)
		if err != nil {
			hangUp(targetConn)
			rt.limited(err)
			return s.replyFailure(ctx, c, err.Error())
		}
		releaseSplice = both
	}

	// Reply {Result:true} (no ProxyMode, no hello -- the requester is the CEDAR
	// connector) while the requester socket still has broker-session crypto, THEN
	// splice the raw sockets (crypto off both sides) and relay opaque bytes.
	if err := s.replySuccess(ctx, c, false); err != nil {
		hangUp(targetConn)
		return err
	}
	if jobFlow {
		rt.flowOpened()
	}
	rt.end(TraceOK)
	c.FinishTrace() // the handler returns only when the relay closes
	s.log.Log(ctx, info, "proxy-connect splice established", "remote", c.RemoteAddr, "target", target,
		"via", s.outbound.describe(), "name", name)
	st := splice(ctx, TracedRelay{Op: OpProxyConnect}, reqEp, s.limits.endpointFor(targetConn.RemoteAddr()),
		c.Stream.GetConnection(), targetConn, s.limits.bandwidthFor(eps...)...)
	rt.flowClosed(st)
	// A relay that only ever logs its start cannot be used to tell a transport
	// failure from an application one. The counterpart carries how much crossed
	// in each direction, how long it lasted, and why it stopped.
	args := append([]any{"remote", c.RemoteAddr, "target", target,
		"via", s.outbound.describe(), "name", name}, st.LogArgs()...)
	if st.OK() {
		s.log.Log(ctx, info, "proxy-connect splice closed", args...)
	} else {
		s.log.Log(ctx, warn, "proxy-connect splice failed", args...)
	}
	return cedarserver.KeepOpen()
}

// outboundTargetAllowed parses target (a Sinful), enforces the loopback/link-local
// refusal and the allow-list, and returns the "host:port" to dial. An empty
// allow-list permits every target the loopback/link-local refusal leaves.
// It returns the "host:port" to dial and the target's shared-port id, if it
// carries one. The id is NOT part of the authorization decision -- the
// allow-list governs which hosts may be reached, and a shared-port id only
// selects a daemon once there -- but it must survive to the dial, or the
// connection lands on the remote shared-port server addressed to nobody.
func (s *Server) outboundTargetAllowed(target string) (string, string, error) {
	info, err := addresses.ParseSinful(target)
	if err != nil {
		return "", "", targetRefused{fmt.Errorf("bad target sinful %q", target)}
	}
	host, port := info.Host, info.Port
	if host == "" || port == "" {
		return "", "", targetRefused{fmt.Errorf("target %q has no host:port", target)}
	}

	// Refuse broker-local scopes so a hostile-but-authenticated requester cannot
	// reach broker-local services (SSRF). Checked here by literal IP and by
	// obvious loopback hostnames, and again on the resolved address at dial time
	// (RefuseLocalAddresses).
	if ip := net.ParseIP(host); ip != nil {
		if isLocalIP(ip) {
			return "", "", targetRefused{fmt.Errorf("target %q is loopback/link-local (refused)", host)}
		}
	} else if strings.EqualFold(host, "localhost") {
		return "", "", targetRefused{fmt.Errorf("target %q is loopback (refused)", host)}
	}

	if !s.matchAllowlist(host) {
		return "", "", targetRefused{fmt.Errorf("target host %q not permitted by CCB_OUTBOUND_TARGET_ALLOWLIST", host)}
	}
	return net.JoinHostPort(host, port), info.SharedPortID, nil
}

// targetRefused is outboundTargetAllowed's refusal of a target.
type targetRefused struct{ error }

func (e targetRefused) Unwrap() error { return e.error }

// matchAllowlist reports whether host matches any allow-list entry. An entry is a
// CIDR ("10.0.0.0/8"), a glob ("*.example.com", "192.168.*"), or an exact
// host/IP literal (case-insensitive). An empty list (all entries blank) permits
// all targets except the loopback/link-local ones already refused by the caller --
// set a narrower list to restrict the outbound proxy to a specific target set.
func (s *Server) matchAllowlist(host string) bool {
	ip := net.ParseIP(host)
	hasEntry := false
	for _, pat := range s.cfg.OutboundTargetAllowlist {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		hasEntry = true
		if _, cidr, err := net.ParseCIDR(pat); err == nil {
			if ip != nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if strings.ContainsAny(pat, "*?[") {
			if ok, _ := filepath.Match(strings.ToLower(pat), strings.ToLower(host)); ok {
				return true
			}
			continue
		}
		if strings.EqualFold(pat, host) {
			return true
		}
	}
	// No non-blank entries configured: permit all (loopback/link-local already
	// refused by the caller). A configured-but-unmatched host is denied.
	return !hasEntry
}

// isLocalIP reports whether ip means this host or its own links: loopback,
// link-local and unspecified addresses. The broker connects to none of them for
// a remote party, be it a daemon or a job.
func isLocalIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// RefuseLocalAddresses is a Config.DialControl that refuses loopback,
// link-local and unspecified destinations, judged by the resolved IP, so a
// remote party cannot point the broker at its own host's services.
func RefuseLocalAddresses(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("ccbserver: bad dial address %q: %w", address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("ccbserver: dial address %q is not an IP", address)
	}
	if isLocalIP(ip) {
		return fmt.Errorf("ccbserver: refusing to dial local address %s", host)
	}
	return nil
}

// chainDialControl returns a dial control that runs each non-nil control in
// turn, failing on the first error.
func chainDialControl(controls ...func(network, address string, c syscall.RawConn) error) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		for _, control := range controls {
			if control == nil {
				continue
			}
			if err := control(network, address, c); err != nil {
				return err
			}
		}
		return nil
	}
}
