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
	if err := json.NewDecoder(io.LimitReader(c, 4<<10)).Decode(&x); err != nil {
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

	// A job has no address the limits know, like a daemon behind a carrier:
	// its flows count against the default class and the broker's totals.
	ep := endpoint{noSource: true}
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
	if err != nil {
		rt.result().targetRefused = errors.As(err, new(targetRefused))
		rt.end(TraceUnreachable)
		log.Debug("job flow failed", "via", s.outbound.describe(), "error", err)
		return err
	}
	defer func() { _ = target.Close() }()
	eps := []endpoint{ep}
	if direct {
		// As for CCB_PROXY_CONNECT: the broker that dials charges the
		// target's network too.
		eps = append(eps, s.limits.endpointFor(target.RemoteAddr()))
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
	rt.end(TraceOK)
	// The session ending ends its flows.
	defer context.AfterFunc(ctx, func() {
		_ = inside.Close()
		_ = target.Close()
	})()
	st := s.splice(ctx, TracedRelay{Op: OpJobFlow}, ep, s.limits.endpointFor(target.RemoteAddr()),
		inside, target, s.limits.bandwidthFor(eps...)...)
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
