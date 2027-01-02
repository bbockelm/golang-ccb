package ccbserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/htcondor/golang-htcondor/audit"

	cedarserver "github.com/htcondor/cedar/server"
)

// Journal record types for registrations, requests, and the close of a job's
// flow.
const (
	recordRegister = "app.ccb.register"
	recordRequest  = "app.ccb.request"
	recordFlow     = "app.ccb.flow"
)

// AuditEvents selects which registrations and requests Config.AuditJournal
// records. The zero value records none.
type AuditEvents struct {
	// Registrations records each CCB_REGISTER (app.ccb.register).
	Registrations bool
	// Requests records each CCB_REQUEST, CCB_PROXY_CONNECT, relay hop
	// forwarded down this broker's upstream registration, and flow of a job
	// through this broker's VPN (app.ccb.request).
	Requests bool
	// JobFlows records the flows of jobs alone, as Requests would: each
	// CCB_PROXY_CONNECT that opens one, and each flow through this broker's
	// VPN.
	//
	// With either, a job's flow that the broker dials itself also has an
	// app.ccb.flow record when it closes.
	JobFlows bool
}

// SetAuditEvents changes which registrations and requests are recorded,
// from the next one that arrives. It does nothing without an AuditJournal.
func (s *Server) SetAuditEvents(ev AuditEvents) {
	s.auditRegistrations.Store(ev.Registrations)
	s.auditRequests.Store(ev.Requests)
	s.auditJobFlows.Store(ev.JobFlows)
}

// AuditEvents returns which registrations and requests are recorded.
func (s *Server) AuditEvents() AuditEvents {
	return AuditEvents{Registrations: s.auditRegistrations.Load(), Requests: s.auditRequests.Load(),
		JobFlows: s.auditJobFlows.Load()}
}

// maxAuditString bounds each string a peer chose (a name, an address, a
// ccbid) as it is recorded.
const maxAuditString = 256

// clip returns s cut to at most maxAuditString bytes, at a rune boundary.
func clip(s string) string {
	if len(s) <= maxAuditString {
		return s
	}
	n := maxAuditString
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Reasons a request or registration was malformed. Every other failure's
// Reason is its TraceOutcome name.
const (
	auditUnreadable           = "unreadable_ad"
	auditMissingClaimID       = "missing_claim_id"
	auditBadCCBID             = "bad_ccbid"
	auditMissingReturnAddress = "missing_return_address"
	auditMissingTargetAddress = "missing_target_address"
	auditDuplicateConnectID   = "duplicate_connect_id"
	auditBadRoute             = "bad_route"
)

// auditReasonNotAuthorized is the Reason of a request or registration the
// authorization policy refused.
const auditReasonNotAuthorized = "not_authorized"

// Why a registration that presented a prior ccbid got a new one, for
// Details.ReconnectRefused.
const (
	reconnectUnknownCCBID = "unknown_ccbid"
	reconnectNoCookie     = "no_cookie"
	reconnectBadCookie    = "cookie_mismatch"
	reconnectOtherIP      = "peer_ip_mismatch"
	reconnectBadContact   = "bad_ccbid"
)

// auditOutcome maps how an operation ended to the record's Outcome and
// Reason. reason, when set, names what was malformed about a bad request.
func auditOutcome(o TraceOutcome, reason string) (string, string) {
	switch o {
	case TraceOK:
		return audit.OutcomeSuccess, ""
	case TraceDenied:
		return audit.OutcomeDenied, auditReasonNotAuthorized
	case TraceLimited:
		return audit.OutcomeDenied, TraceLimited.String()
	case TraceBadRequest:
		if reason != "" {
			return audit.OutcomeFailure, reason
		}
	}
	return audit.OutcomeFailure, o.String()
}

// auditPeer is who an operation came from, as its record names them.
type auditPeer struct {
	actor         string // the identity the peer authenticated as; "" if it did not
	authenticated bool
	method        string
	addr          string
}

func peerOf(c *cedarserver.Conn) auditPeer {
	p := auditPeer{addr: c.RemoteAddr}
	if user := c.AuthorizationUser(); user != cedarserver.UnauthenticatedFQU {
		p.actor, p.authenticated = user, true
	}
	if c.Negotiation != nil {
		p.method = string(c.Negotiation.NegotiatedAuth)
	}
	return p
}

func (p auditPeer) fill(e *audit.AppEvent) {
	e.Actor = p.actor
	e.Peer = p.addr
	e.Details["Authenticated"] = p.authenticated
	if p.method != "" {
		e.Details["AuthMethod"] = p.method
	}
}

// limitDetails adds what limit refused an operation, when err names one.
func limitDetails(d map[string]any, err error) {
	var le *LimitError
	if !errors.As(err, &le) {
		return
	}
	d["Limit"] = le.What
	d["LimitScope"] = le.Scope
	if le.Class != "" {
		d["Class"] = le.Class
	}
}

// requestAudit gathers one request's app.ccb.request record as the request
// is served. It never holds the request's connect id (ClaimId), which the
// target presents to prove the reverse connection is the one asked for.
type requestAudit struct {
	j  audit.AppRecorder
	op string
	// jobsOnly records the request only if it is a job's flow.
	jobsOnly bool
	auditPeer

	requested  string // the ccbid (or, for CCB_PROXY_CONNECT, the address) asked for, as sent
	name       string // the name the requester gave
	returnAddr string
	route      string
	streaming  bool
	targetName string // the name the target registered under
	reason     string
	limitErr   error

	// An inbound relay hop's requester authenticated to another broker.
	origRequester string
	priorHop      string

	// For a job's flow at the broker that dials its destination: the
	// address dialed, or refused, as the policy judges it (asIPv4); its
	// origin ASNs and their holders; and the id its app.ccb.flow record
	// shares with this one.
	dst     netip.Addr
	dstASNs []any
	dstOrg  string
	flowID  string
}

// destination adds the destination a job's flow was dialed at to d.
func (a *requestAudit) destination(d map[string]any) {
	if !a.dst.IsValid() {
		return
	}
	d["DestinationAddress"] = a.dst.String()
	if len(a.dstASNs) > 0 {
		d["DestinationASNs"] = a.dstASNs
	}
	setNonEmpty(d, "DestinationOrg", a.dstOrg)
}

// newFlowID returns an id for a job's flow: 16 hex digits.
func newFlowID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Reasons a job's flow closed, for its app.ccb.flow record.
const (
	flowClosedEOF   = "eof"           // both ends finished
	flowClosedCut   = "cut"           // an end was reset or lost, or the flow was ended
	flowClosedError = "error"         // a copy failed
	flowHalfOpen    = "half_open"     // nothing moved for long with one direction open
	flowDrainExpiry = "drain_timeout" // the drain grace expired with a direction copying
)

func flowCloseReason(st spliceStats) string {
	switch {
	case errors.Is(st.Err, errJobFlowCut):
		return flowClosedCut
	case st.Err != nil:
		return flowClosedError
	case st.HalfOpen:
		return flowHalfOpen
	case st.Truncated:
		return flowDrainExpiry
	}
	return flowClosedEOF
}

// recordClose records the close of the job's flow whose request a recorded.
func (a *requestAudit) recordClose(st spliceStats) {
	e := audit.NewAppEvent(recordFlow, "")
	e.Outcome, e.Reason = audit.OutcomeSuccess, flowCloseReason(st)
	if !st.OK() {
		e.Outcome, e.Error = audit.OutcomeFailure, clip(st.Reason())
	}
	e.Subject = a.requested
	e.Details = map[string]any{"Op": a.op, "FlowID": a.flowID}
	a.fill(&e)
	d := e.Details
	setNonEmpty(d, "Name", a.name)
	a.destination(d)
	d["BytesToTarget"] = st.ToTarget
	d["BytesToRequester"] = st.ToRequester
	d["Duration"] = st.Duration.Round(time.Millisecond).Seconds()
	a.j.RecordApp(context.Background(), e)
}

func (a *requestAudit) record(res RequestResult) {
	e := audit.NewAppEvent(recordRequest, "")
	e.Outcome, e.Reason = auditOutcome(res.Outcome, a.reason)
	e.Subject = a.requested
	e.Target = a.targetName
	e.Details = map[string]any{"Op": a.op}
	a.fill(&e)
	d := e.Details
	setNonEmpty(d, "Name", a.name)
	setNonEmpty(d, "ReturnAddress", a.returnAddr)
	setNonEmpty(d, "Route", a.route)
	setNonEmpty(d, "Mode", res.Mode)
	setNonEmpty(d, "Transport", res.Transport)
	setNonEmpty(d, "OriginalRequester", a.origRequester)
	setNonEmpty(d, "PriorHop", a.priorHop)
	a.destination(d)
	setNonEmpty(d, "FlowID", a.flowID)
	if a.streaming {
		d["StreamingRequired"] = true
	}
	if res.CCBID != 0 {
		d["CCBID"] = strconv.FormatUint(res.CCBID, 10)
	}
	if res.CarrierHop {
		d["CarrierHop"] = true
	}
	if res.TargetCarrier {
		d["TargetCarrier"] = true
	}
	if res.Outcome == TraceLimited {
		limitDetails(d, a.limitErr)
	}
	a.j.RecordApp(context.Background(), e)
}

// registerAudit gathers one registration's app.ccb.register record. It never
// holds the reconnect cookie (ClaimId) either side sent.
type registerAudit struct {
	j audit.AppRecorder
	auditPeer

	name             string
	claimedCCBID     string // the prior ccbid the registrant asked to reclaim
	reconnectRefused string
	contact          string
	reason           string
	limitErr         error
}

func (a *registerAudit) record(res RegisterResult) {
	e := audit.NewAppEvent(recordRegister, "")
	e.Outcome, e.Reason = auditOutcome(res.Outcome, a.reason)
	if res.Outcome == TraceOK {
		e.Reason = "new"
		if res.Reconnect {
			e.Reason = "reconnect"
		}
	}
	if res.CCBID != 0 {
		e.Subject = strconv.FormatUint(res.CCBID, 10)
	}
	e.Details = map[string]any{}
	a.fill(&e)
	d := e.Details
	setNonEmpty(d, "Name", a.name)
	setNonEmpty(d, "Contact", a.contact)
	setNonEmpty(d, "ClaimedCCBID", a.claimedCCBID)
	setNonEmpty(d, "ReconnectRefused", a.reconnectRefused)
	if res.Carrier {
		d["Carrier"] = true
	}
	if res.Outcome == TraceLimited {
		limitDetails(d, a.limitErr)
	}
	a.j.RecordApp(context.Background(), e)
}

func setNonEmpty(d map[string]any, k, v string) {
	if v != "" {
		d[k] = v
	}
}

// addrString renders a connection's remote address, or "" for none.
func addrString(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	return c.RemoteAddr().String()
}
