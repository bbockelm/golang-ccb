package ccbserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// JobNetwork is how the flows of jobs on this broker's VPN (package vpn) leave
// it: each through the broker's outbound transport, like a daemon's outbound
// connection, and counted, limited, traced and recorded as one.
type JobNetwork struct {
	s *Server

	mu      sync.Mutex
	exit    JobExit
	checked time.Time // when exit was last confirmed
}

// JobNetwork returns the broker's job network. The broker publishes VPN
// statistics from then on.
func (s *Server) JobNetwork() *JobNetwork {
	s.jobNet.CompareAndSwap(nil, &JobNetwork{s: s})
	return s.jobNet.Load()
}

// JobFlow is a connection a job opened.
type JobFlow struct {
	Network string // "tcp" or "udp"
	Dst     netip.AddrPort
	// UID is the user whose session it is, and Label what that user says the
	// session is for; neither decides anything.
	UID   uint32
	Label string
}

// jobExitGood is how long an exit that said it carries job traffic is taken
// at its word.
const jobExitGood = time.Minute

// Check reports what the exit does for jobs, or why this broker cannot carry
// their traffic: no exit can be reached, or the one reached does not take it.
func (j *JobNetwork) Check(ctx context.Context) (JobExit, error) {
	// Held while asking, so that a burst of sessions asks once.
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.checked.IsZero() && time.Since(j.checked) < jobExitGood {
		return j.exit, nil
	}
	c, err := j.s.outbound.connect(ctx, jobTargetCheck, j.s.outboundTTL())
	if err != nil {
		return JobExit{}, fmt.Errorf("no exit for job traffic: %w", err)
	}
	defer func() { _ = c.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetReadDeadline(dl)
	}
	var x JobExit
	if err := json.NewDecoder(io.LimitReader(c, maxJobExitAnswer)).Decode(&x); err != nil {
		return JobExit{}, fmt.Errorf("no exit for job traffic: reading its answer: %w", err)
	}
	j.exit, j.checked = x, time.Now()
	return x, nil
}

// Dial connects to dst from the exit on the broker's own behalf, for the
// VPN's DNS lookups.
func (j *JobNetwork) Dial(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	return j.s.outbound.connect(ctx, jobTarget("tcp", dst), j.s.outboundTTL())
}

// SessionStarted counts a session, until ended is called.
func (j *JobNetwork) SessionStarted() (ended func()) {
	j.s.stats.inc(statVPNSessions)
	j.s.stats.gaugeAdd(gaugeVPNSessionsActive, 1)
	return func() { j.s.stats.gaugeAdd(gaugeVPNSessionsActive, -1) }
}

// SessionRefused counts a session refused.
func (j *JobNetwork) SessionRefused() { j.s.stats.inc(statVPNSessionsRefused) }

// Relay reaches f's destination, then calls accept for the job's end of the
// connection and relays until it closes. accept is not called if the
// destination cannot be reached.
func (j *JobNetwork) Relay(ctx context.Context, f JobFlow, accept func() (net.Conn, error)) error {
	s := j.s
	var rt requestTrace
	ctx = s.traceRequest(ctx, OpJobFlow, nil, &rt)
	defer rt.end(TraceError) // every path below that does not report its own outcome
	rt.jobFlow(f)
	log := s.log.With("network", f.Network, "dst", f.Dst.String(), "uid", f.UID, "session", f.Label)

	// A job has no address the limits know, like a daemon behind a carrier.
	ep := endpoint{noSource: true}.forJob()
	if err := s.limits.take(ctx, kindProxyConnect, s.maxWait(), ep); err != nil {
		rt.limited(err)
		return err
	}
	release, err := s.limits.acquire(kindSplices, ep)
	if err != nil {
		rt.limited(err)
		return err
	}
	defer func() { release() }()

	_, direct := s.outbound.(*tcpDirectTransport)
	rt.result().Transport = TransportNextHop
	if direct {
		rt.result().Transport = TransportDirect
	}
	start := time.Now()
	target, err := s.outbound.connect(ctx, jobTarget(f.Network, f.Dst), s.outboundTTL())
	rt.result().Dial = time.Since(start)
	if direct {
		s.jobDialed(&rt, target, err)
	}
	if err != nil {
		rt.result().targetRefused = errors.As(err, new(targetRefused))
		rt.end(TraceUnreachable)
		log.Debug("job flow failed", "via", s.outbound.describe(), "error", err)
		return err
	}
	relaying := false
	defer func() {
		if !relaying {
			reset(target)
		}
	}()
	eps := []endpoint{ep}
	if direct {
		// As for CCB_PROXY_CONNECT: the broker that dials charges the
		// target's network too.
		eps = append(eps, s.limits.endpointFor(target.RemoteAddr()).forJob())
		release()
		if release, err = s.limits.acquire(kindSplices, eps...); err != nil {
			release = func() {}
			rt.limited(err)
			return err
		}
	}

	inside, err := accept()
	if err != nil {
		return err
	}
	if direct {
		rt.flowOpened()
	}
	rt.end(TraceOK)
	relaying = true
	st := s.spliceJob(ctx, TracedRelay{Op: OpJobFlow}, ep, s.limits.endpointFor(target.RemoteAddr()),
		inside, target, s.limits.bandwidthFor(eps...)...)
	rt.flowClosed(st)
	if log.Enabled(ctx, slog.LevelDebug) {
		log.Debug("job flow closed", st.LogArgs()...)
	}
	return nil
}

// outboundTTL is the hop budget of an outbound connection that starts here.
func (s *Server) outboundTTL() int {
	if s.cfg.OutboundTTL > 0 {
		return s.cfg.OutboundTTL
	}
	return 8
}

// jobFlow records whose flow a request is, and where it goes.
func (rt *requestTrace) jobFlow(f JobFlow) {
	rt.res.jobFlow = true
	rt.remote = f.Label
	if a := rt.audit; a != nil {
		a.actor = "uid " + strconv.FormatUint(uint64(f.UID), 10)
		a.requested, a.name = jobTarget(f.Network, f.Dst), clip(f.Label)
	}
}

// jobDialed records where the broker dialed a job's flow, which conn and err
// are the outbound transport's answer for: the address it connected to, or
// the one refused or last dialed, and that address's origin ASNs and their
// holders. It does nothing unless the request is recorded.
func (s *Server) jobDialed(rt *requestTrace, conn net.Conn, err error) {
	if rt == nil || rt.audit == nil {
		return
	}
	a := dialedAddr(conn, err)
	if !a.IsValid() {
		return
	}
	rt.audit.dst = a
	// The policy and the AS organizations table are swapped whole on a
	// reload, so neither lookup waits for one.
	if asns := s.limits.policy().origins(a); len(asns) > 0 {
		rt.audit.dstASNs = originList(asns)
		rt.audit.dstOrg = clip(s.limits.rep.orgs.Load().Describe(asns))
	}
}

// dialedAddr is the address a job's flow reached, from conn, or failed at,
// from err; invalid if neither says.
func dialedAddr(conn net.Conn, err error) netip.Addr {
	if err != nil {
		var at *jobDstError
		if errors.As(err, &at) {
			return at.addr
		}
		return netip.Addr{}
	}
	if conn == nil {
		return netip.Addr{}
	}
	var ap netip.AddrPort
	switch ra := conn.RemoteAddr().(type) {
	case *net.TCPAddr:
		ap = ra.AddrPort()
	case *net.UDPAddr:
		ap = ra.AddrPort()
	default:
		return netip.Addr{}
	}
	return asIPv4(ap.Addr())
}

// flowOpened gives a job's flow the broker dialed, and is about to relay,
// the id its close record is found by.
func (rt *requestTrace) flowOpened() {
	if rt != nil && rt.audit != nil && rt.res.jobFlow {
		rt.audit.flowID = newFlowID()
	}
}

// flowClosed records the close of a flow flowOpened named.
func (rt *requestTrace) flowClosed(st spliceStats) {
	if rt != nil && rt.audit != nil && rt.audit.flowID != "" {
		rt.audit.recordClose(st)
	}
}
