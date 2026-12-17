package ccbserver

import (
	"context"
	"net"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/rpctrace"
	cedarserver "github.com/htcondor/cedar/server"
	"golang.org/x/time/rate"
)

// Tracing hooks: what the broker reports about each operation, for an embedder
// to record as spans.
//
// The broker does not import a tracing library. It calls these hooks at its
// span points with typed descriptions of the work, and the embedder (the
// htc-ccb daemon's tracing package, or a host that embeds the broker) turns
// them into spans. This is the pattern dbrpc's ServeOptions.TraceRequest uses.
//
// The descriptions never carry a connect id (ClaimId, a secret the target must
// present), an address, or an error message, which can quote either: spans are
// exported off the host. Peer is passed for the embedder's trust decision and
// must not be recorded.
//
// See docs/design/TRACING.md for the span plan and the trust model.

// Tracing holds the hooks. A nil *Tracing, or a nil field, skips that span point
// at the cost of one comparison.
type Tracing struct {
	// Request is called when the broker starts serving a request: a
	// CCB_REQUEST, a CCB_PROXY_CONNECT, or a relay hop forwarded down this
	// broker's upstream registration. It returns the context the rest of the
	// request runs under (so a Relay span is its child) and a function the
	// broker calls once, when the request is answered -- before any relay that
	// follows, which can last as long as the connection it carries.
	//
	// A nil returned context keeps ctx; a nil function records nothing.
	Request func(ctx context.Context, r TracedRequest) (context.Context, func(RequestResult))

	// Relay is called when a splice starts, with the context Request
	// returned, and returns a function called once when the splice ends.
	Relay func(ctx context.Context, r TracedRelay) func(RelayResult)

	// Register is called when a CCB_REGISTER arrives, and returns a function
	// called once when the registration is answered. The persistent
	// connection that follows is not part of it: it lives for days, and a
	// span is exported only when it ends.
	Register func(ctx context.Context, r TracedRegister) func(RegisterResult)

	// Command is installed as the TraceCommand hook of the cedar command
	// server New creates, so every command the broker serves gets a span for
	// its handshake and dispatch, and the span points above run under it: a
	// Request or Register span is the child of its command's span. It is
	// where the trust decision for a caller's trace context is made, once
	// per command (see cedarserver.Server.TraceCommand). A host that calls
	// RegisterOn with its own command server installs its own hook there;
	// the broker does not touch a server it did not create.
	Command func(ctx context.Context, cmd cedarserver.TracedCommand) (context.Context, func(cedarserver.TraceResult))

	// Inject reports the span context ctx carries, so the broker can send its
	// own span onward: as the CCBTraceParent of a request it forwards to a
	// target, and in the security handshake of a CCB_PROXY_CONNECT to its
	// next-hop broker. Only a valid, sampled context is ever sent. Nil sends
	// nothing.
	Inject func(ctx context.Context) (rpctrace.TraceContext, bool)

	// Remote returns ctx carrying t, a trace context that reached the broker
	// outside a command handshake: the CCBTraceParent another broker forwarded
	// down this inside broker's upstream registration. With trusted it is the
	// parent of the next span started under the returned context; otherwise
	// that span roots a trace of its own and links to t. Nil ignores t.
	Remote func(ctx context.Context, t rpctrace.TraceContext, trusted bool) context.Context

	// ReverseConnect is installed as the TraceReverseConnect hook of an inside
	// broker's upstream registration (cedar's ccb.Listener), so the reverse
	// connection it makes when the upstream broker forwards a request to it
	// is a span. A Go target that registers with a broker installs the same
	// kind of hook on its own Listener.
	ReverseConnect func(ctx context.Context, r ccb.TracedReverseConnect) func(ccb.ReverseConnectResult)
}

// The operations a TracedRequest or TracedRelay names.
const (
	OpRequest      = "CCB_REQUEST"
	OpProxyConnect = "CCB_PROXY_CONNECT"
	// OpInboundRelay is a recursive inbound tunnel hop: the upstream broker
	// forwarded a request down this broker's registration, and this broker
	// relays it to the next hop. It arrives on no command of its own.
	OpInboundRelay = "inbound_relay"
	// OpJobFlow is a connection a job opened through this broker's VPN
	// (jobnet.go). It arrives on no command either.
	OpJobFlow = "job_flow"
)

// TracedRequest describes a request as it starts.
type TracedRequest struct {
	// Op is OpRequest, OpProxyConnect, OpInboundRelay or OpJobFlow.
	Op string
	// Peer is the identity the requester is authorized as, or "" for an
	// inbound relay hop (whose requester authenticated to another broker).
	// For the embedder's trust decision only; never record it.
	Peer string
	// Authenticated reports that the requester authenticated to this broker.
	Authenticated bool
}

// TraceOutcome is how a traced operation ended.
type TraceOutcome uint8

const (
	// TraceOK is an operation that did what was asked.
	TraceOK TraceOutcome = iota
	// TraceError is a failure not named below: a write to the requester or
	// the target that failed, an internal error.
	TraceError
	// TraceBadRequest is a request the broker could not read or act on: an
	// unreadable ad, a missing attribute, a malformed ccbid.
	TraceBadRequest
	// TraceDenied is a request the authorization policy refused.
	TraceDenied
	// TraceLimited is a request a rate limit or cap refused.
	TraceLimited
	// TraceNoTarget is a request for a ccbid nothing is registered under.
	TraceNoTarget
	// TraceForwardFailed is a request the broker could not write to the
	// target's registration connection.
	TraceForwardFailed
	// TraceTargetFailed is a request the target reported it could not
	// complete: its reverse connect failed.
	TraceTargetFailed
	// TraceTimeout is a request whose target did not answer, or did not
	// connect back, within the request timeout.
	TraceTimeout
	// TraceUnreachable is an outbound proxy request whose target, or next
	// hop, could not be reached.
	TraceUnreachable
	// TraceNotReady is a registration an inside broker refused because it
	// has no tunnel contact to nest the registrant's under yet.
	TraceNotReady
	// TraceCancelled is an operation abandoned because its context ended: the
	// broker is shutting down.
	TraceCancelled
)

func (o TraceOutcome) String() string {
	switch o {
	case TraceOK:
		return "ok"
	case TraceError:
		return "error"
	case TraceBadRequest:
		return "bad_request"
	case TraceDenied:
		return "denied"
	case TraceLimited:
		return "limited"
	case TraceNoTarget:
		return "no_target"
	case TraceForwardFailed:
		return "forward_failed"
	case TraceTargetFailed:
		return "target_failed"
	case TraceTimeout:
		return "timeout"
	case TraceUnreachable:
		return "unreachable"
	case TraceNotReady:
		return "not_ready"
	case TraceCancelled:
		return "cancelled"
	}
	return "unknown"
}

// The ways a broker serves a request, for RequestResult.Mode.
const (
	// ModeStandard asks the target to connect back to the requester
	// directly; the broker sees only the target's result report.
	ModeStandard = "standard"
	// ModeProxy asks the target to connect back to the broker, which
	// splices it to the requester.
	ModeProxy = "proxy"
)

// The ways an outbound proxy reaches its target, for RequestResult.Transport.
const (
	TransportDirect  = "direct"
	TransportNextHop = "next_hop"
)

// RequestResult is what a request did. Fields that do not apply to the
// request's Op, or that it did not reach, are zero.
type RequestResult struct {
	Outcome TraceOutcome

	// Mode is ModeStandard or ModeProxy, once decided.
	Mode string
	// CCBID is the target's ccbid, once resolved.
	CCBID uint64
	// RouteHops counts the downstream hops beyond the target, for a request
	// through a recursive tunnel.
	RouteHops int
	// CarrierHop reports a request that named a carrier's id and was
	// collapsed onto the target behind it.
	CarrierHop bool

	// TargetCarrier reports a target that registered over a carrier.
	TargetCarrier bool
	// TargetAge is how long the target had been registered when the request
	// was forwarded to it, and TargetIdle how long since it last sent the
	// broker anything (a heartbeat or a result). A long idle time on a
	// request that timed out points at a dead registration.
	TargetAge  time.Duration
	TargetIdle time.Duration
	// TargetPending counts the requests outstanding to the target, this one
	// included, when it was forwarded.
	TargetPending int64

	// Await is how long the broker waited, after forwarding, for the target's
	// result (standard) or its reverse connection (proxy).
	Await time.Duration

	// Transport is TransportDirect or TransportNextHop, for an outbound
	// proxy request, and Dial how long reaching the target took.
	Transport string
	Dial      time.Duration

	// targetRefused marks an outbound proxy request whose target this broker
	// does not permit (see outboundTargetAllowed); the statistics count it
	// as HTCondor's CCB does.
	targetRefused bool

	// jobFlow marks job traffic: a flow of this broker's VPN, or an outbound
	// proxy request carrying one from another broker's.
	jobFlow bool
}

// TracedRelay describes a splice as it starts.
type TracedRelay struct {
	// Op is the operation the relay serves (see TracedRequest.Op).
	Op string
	// CCBID is the target's ccbid, or 0 for an outbound proxy relay.
	CCBID uint64
}

// RelayResult is how a splice ended; see spliceStats.
type RelayResult struct {
	BytesToTarget    int64
	BytesToRequester int64
	Duration         time.Duration
	// Outcome is TraceOK for a clean close, TraceError for a copy error, and
	// TraceTimeout for a relay cut short by the drain grace.
	Outcome TraceOutcome
	// NoHalfClose reports a transport that could not propagate a half-close.
	NoHalfClose bool
}

// TracedRegister describes a registration as it starts.
type TracedRegister struct {
	// Peer and Authenticated are as for TracedRequest.
	Peer          string
	Authenticated bool
}

// RegisterResult is what a registration did.
type RegisterResult struct {
	Outcome TraceOutcome
	// CCBID is the ccbid assigned, and Reconnect reports that it was a prior
	// one the target reclaimed.
	CCBID     uint64
	Reconnect bool
	// Carrier reports a target that registered over a carrier.
	Carrier bool
	// TunnelWait is how long an inside broker held the registration waiting
	// for its own upstream registration.
	TunnelWait time.Duration
}

// injectTraceParent writes the span context ctx carries into fwd, a request
// the broker is about to forward to a target, as ccb.AttrCCBTraceParent: the
// broker's own span, never the context the requester sent (Tracing.Inject sees
// the span the Request hook started). It writes nothing when tracing is off or
// the span is not sampled, so an untraced request is byte-for-byte what it was.
func (s *Server) injectTraceParent(ctx context.Context, fwd *classad.ClassAd) {
	tr := s.cfg.Tracing
	if tr == nil || tr.Inject == nil {
		return
	}
	if t, ok := tr.Inject(ctx); ok {
		ccb.SetTraceParent(fwd, t)
	}
}

// remoteTrace returns ctx carrying a trace context that arrived outside a
// handshake, through Tracing.Remote; ctx unchanged when there is none or no
// hook.
func (s *Server) remoteTrace(ctx context.Context, t rpctrace.TraceContext, trusted bool) context.Context {
	tr := s.cfg.Tracing
	if tr == nil || tr.Remote == nil || !t.IsValid() {
		return ctx
	}
	if nctx := tr.Remote(ctx, t, trusted); nctx != nil {
		return nctx
	}
	return ctx
}

// requestTrace accumulates one request's RequestResult, for the Request hook,
// the request's app.ccb.request record, the broker's statistics and its log.
// The request's handler owns it, so an untraced request allocates nothing for
// it. A nil *requestTrace records nothing, and every method is a no-op on
// it. It is used from the request's own goroutine only.
type requestTrace struct {
	finish func(RequestResult) // nil when untraced
	audit  *requestAudit       // nil when not recorded
	stats  *brokerStats        // nil when the broker keeps none
	log    *resultLog          // nil when not logged
	op     string
	res    RequestResult
	done   bool

	// For the log.
	remote   string // the requester's address
	id       uint64 // the request id sent to the target, once assigned
	answer   string // what the target reported, for a standard request
	reason   string // what was malformed, or the error the target gave
	limitErr error
}

// What a target reported about a standard request, for requestTrace.answer.
const (
	answerConnected = "connected"
	answerFailed    = "failed"
)

// traceRequest starts tracing, recording and counting a request in rt,
// returning the context to serve it under. c is nil for a relay hop, which
// arrived on no command.
func (s *Server) traceRequest(ctx context.Context, op string, c *cedarserver.Conn, rt *requestTrace) context.Context {
	*rt = requestTrace{stats: s.stats, log: s.results, op: op}
	if c != nil {
		rt.remote = c.RemoteAddr
	}
	if tr := s.cfg.Tracing; tr != nil && tr.Request != nil {
		r := TracedRequest{Op: op}
		if c != nil {
			r.Peer = c.AuthorizationUser()
			r.Authenticated = r.Peer != cedarserver.UnauthenticatedFQU
		}
		var nctx context.Context
		nctx, rt.finish = tr.Request(ctx, r)
		if nctx != nil {
			ctx = nctx
		}
	}
	// Whether a proxy request is a job's flow shows once its ad is read.
	all, jobs := s.auditRequests.Load(), s.auditJobFlows.Load() && (op == OpJobFlow || op == OpProxyConnect)
	if j := s.cfg.AuditJournal; j != nil && (all || jobs) {
		rt.audit = &requestAudit{j: j, op: op, jobsOnly: !all}
		if c != nil {
			rt.audit.auditPeer = peerOf(c)
		}
	}
	return ctx
}

// end reports the request with outcome o. Only the first call has an effect,
// so a deferred end(TraceError) covers every path that did not report.
func (rt *requestTrace) end(o TraceOutcome) {
	if rt == nil || rt.done {
		return
	}
	rt.done = true
	rt.res.Outcome = o
	if rt.finish != nil {
		rt.finish(rt.res)
	}
	if rt.audit != nil && (!rt.audit.jobsOnly || rt.res.jobFlow) {
		rt.audit.record(rt.res)
	}
	rt.stats.requestEnded(rt.op, &rt.res)
	rt.log.record(rt)
}

// assigned records the id the request was forwarded to its target under.
func (rt *requestTrace) assigned(id uint64) {
	if rt != nil {
		rt.id = id
	}
}

// answered records the target's report on a standard request.
func (rt *requestTrace) answered(res replyResult) {
	if rt == nil {
		return
	}
	if res.success {
		rt.answer = answerConnected
		return
	}
	rt.answer, rt.reason = answerFailed, res.errMsg
}

// malformed ends a request the broker could not act on, naming what was
// wrong with it for the record.
func (rt *requestTrace) malformed(reason string) {
	if rt != nil && !rt.done {
		rt.reason = reason
		if rt.audit != nil {
			rt.audit.reason = reason
		}
	}
	rt.end(TraceBadRequest)
}

// limited ends a request a rate limit or cap refused; err says which.
func (rt *requestTrace) limited(err error) {
	if rt != nil && !rt.done {
		rt.limitErr = err
		if rt.audit != nil {
			rt.audit.limitErr = err
		}
	}
	rt.end(TraceLimited)
}

// asked records what the requester asked for: the ccbid (or the address, for
// CCB_PROXY_CONNECT) as sent, the name it gave, where the target is to
// connect back to, the route through a tunnel, and whether it needs a
// streamed connection. Never the connect id.
func (rt *requestTrace) asked(requested, name, returnAddr, route string, streaming bool) {
	if rt == nil || rt.audit == nil {
		return
	}
	a := rt.audit
	a.requested, a.name, a.returnAddr, a.route = clip(requested), clip(name), clip(returnAddr), clip(route)
	a.streaming = streaming
}

// relayFor records a relay hop's requester: the outer broker that forwarded
// it (peer), and who that broker said the connection is for.
func (rt *requestTrace) relayFor(peer string, meta ccb.InboundMeta) {
	if rt == nil {
		return
	}
	rt.remote = peer
	if rt.audit == nil {
		return
	}
	a := rt.audit
	a.addr = peer
	head, _ := splitRoute(meta.Route)
	a.requested, a.route = clip(head), clip(meta.Route)
	a.origRequester, a.priorHop = clip(meta.OriginalRequester), clip(meta.PriorHop)
}

// target records the target the request was resolved to.
func (rt *requestTrace) target(t *target) {
	if rt == nil || t == nil {
		return
	}
	now := time.Now()
	rt.res.CCBID = t.id
	rt.res.TargetCarrier = t.carrierID != 0
	if reg := t.registeredAt; !reg.IsZero() {
		rt.res.TargetAge = now.Sub(reg)
	}
	if heard := t.lastHeard.Load(); heard != 0 {
		rt.res.TargetIdle = now.Sub(time.Unix(0, heard))
	}
	if rt.audit != nil {
		rt.audit.targetName = clip(t.name)
	}
}

// result exposes the RequestResult for the caller to fill in fields specific
// to its path. It returns a scratch value when untraced, so callers need no
// nil check.
func (rt *requestTrace) result() *RequestResult {
	if rt == nil {
		return &RequestResult{}
	}
	return &rt.res
}

// splice runs spliceConns, counting it in the broker's statistics and the
// activity of its two ends, and reporting it to the Relay hook when one is
// set.
func (s *Server) splice(ctx context.Context, r TracedRelay, requester, target endpoint, c1, c2 net.Conn, lims ...*rate.Limiter) spliceStats {
	return s.relay(ctx, r, requester, target, func(n *relayBytes) spliceStats {
		return spliceConnsCounting(c1, c2, s.stats, n, lims...)
	})
}

// spliceJob is splice for a job's flow, which ends with ctx too.
func (s *Server) spliceJob(ctx context.Context, r TracedRelay, requester, target endpoint, c1, c2 net.Conn, lims ...*rate.Limiter) spliceStats {
	return s.relay(ctx, r, requester, target, func(n *relayBytes) spliceStats {
		return relayJob(ctx, c1, c2, s.stats, n, lims...)
	})
}

func (s *Server) relay(ctx context.Context, r TracedRelay, requester, target endpoint, run func(*relayBytes) spliceStats) spliceStats {
	var finish func(RelayResult)
	if tr := s.cfg.Tracing; tr != nil && tr.Relay != nil {
		finish = tr.Relay(ctx, r)
	}
	outbound := r.Op == OpProxyConnect || r.Op == OpJobFlow
	s.stats.relayStarted(outbound)
	var n relayBytes
	ended := s.activity.relayStarted(requester, target, outbound, &n)
	st := run(&n)
	ended()
	s.stats.relayEnded(outbound, st.OK())
	if finish != nil {
		res := RelayResult{
			BytesToTarget:    st.ToTarget,
			BytesToRequester: st.ToRequester,
			Duration:         st.Duration,
			NoHalfClose:      st.NoHalfClose,
		}
		switch {
		case st.Err != nil:
			res.Outcome = TraceError
		case st.Truncated:
			res.Outcome = TraceTimeout
		}
		finish(res)
	}
	return st
}

// registerTrace accumulates one registration's RegisterResult, for the
// Register hook and the registration's app.ccb.register record; nil is
// neither, as for requestTrace.
type registerTrace struct {
	finish func(RegisterResult) // nil when untraced
	audit  *registerAudit       // nil when not recorded
	res    RegisterResult
	done   bool
}

func (s *Server) traceRegister(ctx context.Context, c *cedarserver.Conn) *registerTrace {
	var finish func(RegisterResult)
	var a *registerAudit
	if tr := s.cfg.Tracing; tr != nil && tr.Register != nil {
		peer := c.AuthorizationUser()
		finish = tr.Register(ctx, TracedRegister{Peer: peer, Authenticated: peer != cedarserver.UnauthenticatedFQU})
	}
	if j := s.cfg.AuditJournal; j != nil && s.auditRegistrations.Load() {
		a = &registerAudit{j: j, auditPeer: peerOf(c)}
	}
	if finish == nil && a == nil {
		return nil
	}
	return &registerTrace{finish: finish, audit: a}
}

func (rt *registerTrace) end(o TraceOutcome) {
	if rt == nil || rt.done {
		return
	}
	rt.done = true
	rt.res.Outcome = o
	if rt.finish != nil {
		rt.finish(rt.res)
	}
	if rt.audit != nil {
		rt.audit.record(rt.res)
	}
}

// malformed and limited are as for requestTrace.
func (rt *registerTrace) malformed(reason string) {
	if rt != nil && !rt.done && rt.audit != nil {
		rt.audit.reason = reason
	}
	rt.end(TraceBadRequest)
}

func (rt *registerTrace) limited(err error) {
	if rt != nil && !rt.done && rt.audit != nil {
		rt.audit.limitErr = err
	}
	rt.end(TraceLimited)
}

// registrant records what the registrant sent: the name it gave and the
// prior contact it asked to reclaim. Never its reconnect cookie.
func (rt *registerTrace) registrant(name, prevContact string) {
	if rt == nil || rt.audit == nil {
		return
	}
	rt.audit.name, rt.audit.claimedCCBID = clip(name), clip(prevContact)
}

// assigned records the contact handed out, and why a reclaim was refused.
func (rt *registerTrace) assigned(contact, reconnectRefused string) {
	if rt == nil || rt.audit == nil {
		return
	}
	rt.audit.contact, rt.audit.reconnectRefused = contact, reconnectRefused
}

func (rt *registerTrace) result() *RegisterResult {
	if rt == nil {
		return &RegisterResult{}
	}
	return &rt.res
}
