package ccbserver

import (
	"bytes"
	"context"
	"net"
	"strings"

	"github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
)

// Probe-track reasons. The auth track uses cedar's own reason codes, except
// reasonWentAway.
const (
	reasonNonCEDAR       = "non_cedar"               // bytes that are not a CEDAR frame
	reasonSilent         = "silent"                  // held the connection to the deadline, sending nothing
	reasonStalled        = "stalled"                 // part of a frame, then nothing until the deadline
	reasonPartial        = "partial"                 // part of a frame, then the connection failed
	reasonEmpty          = "empty"                   // closed before sending a byte
	reasonUnknownCommand = "unknown_command"         // a raw command with no handler
	reasonUnknownReverse = "unknown_reverse_connect" // CCB_REVERSE_CONNECT naming no outstanding request

	reasonWentAway = "went_away" // the connection failed after the command was read

	// reasonMessageTooLarge is a message over the limit for a peer not yet
	// authorized: a CEDAR message over cedar's pending-phase limit, a
	// WebSocket carrier message over the read limit, an HTTPS carrier
	// request body over the body limit.
	reasonMessageTooLarge = "message_too_large"
)

// tooLargePenalty scores a message over the limit for a peer not yet
// authorized. Neither CEDAR clients nor inside brokers send one.
var tooLargePenalty = penalty{track: trackProbe, reason: reasonMessageTooLarge, weight: 5}

// unknownReversePenalty scores a CCB_REVERSE_CONNECT naming no request the
// broker is waiting on. cedar does not see it; the handler scores it.
var unknownReversePenalty = penalty{track: trackProbe, reason: reasonUnknownReverse, weight: 1, saturable: true}

// penaltyFor maps an audit event to what it scores. Every scored event is
// here, so the weights are in one place. Success, refusals by the broker's
// own limits (cedar reports none), handler failures and cancellations score
// nothing.
func penaltyFor(e audit.Event) (penalty, bool) {
	probe := func(reason string, weight int) penalty {
		return penalty{track: trackProbe, reason: reason, weight: weight}
	}
	auth := func(weight int) penalty {
		return penalty{track: trackAuth, reason: string(e.Reason), weight: weight, detail: e.AuthMethod}
	}
	wentAway := func() penalty {
		return penalty{track: trackAuth, reason: reasonWentAway, weight: 1, detail: e.AuthMethod, saturable: true}
	}
	if e.Type == audit.HandshakeFailed || e.Type == audit.SessionResumeFailed {
		switch e.Reason {
		case audit.ReasonMessageTooLarge:
			return tooLargePenalty, true
		case audit.ReasonBufferRefused:
			// The budget refused for capacity, or for the source's own cap,
			// which the budget scores itself (byteCapPenalty).
			return penalty{}, false
		}
	}
	switch e.Type {
	case audit.HandshakeFailed:
		if e.Stage == audit.StageCommand {
			return commandUnread(e)
		}
		switch e.Reason {
		case audit.ReasonAuthFailed, audit.ReasonKeyExchange:
			return auth(2), true
		case audit.ReasonNoCommonAuthMethod, audit.ReasonNoCommonCryptoMethod,
			audit.ReasonAuthPolicyMismatch, audit.ReasonEncryptionPolicyMismatch,
			audit.ReasonNoMethodSelected, audit.ReasonClientGaveUp, audit.ReasonNoCredential,
			audit.ReasonMethodUnsupported:
			return auth(1), true
		case audit.ReasonIO, audit.ReasonDeadline:
			return wentAway(), true
		}
	case audit.SessionResumeFailed:
		// A handshake that fails while resuming is reported as this instead
		// of HandshakeFailed. session_not_found is every client's first
		// connection after a broker restart; it scores nothing.
		switch e.Reason {
		case audit.ReasonKeyMismatch:
			return auth(2), true
		case audit.ReasonIO, audit.ReasonDeadline:
			return wentAway(), true
		}
	case audit.AuthzDenied:
		switch e.Reason {
		case audit.ReasonLevelNotGranted, audit.ReasonOutsideLimits:
			return auth(2), true
		case audit.ReasonSecurityLevel:
			return auth(1), true
		case audit.ReasonCommandNotFound:
			// A raw command has no session: nothing was negotiated, so it is
			// a probe (or a newer client). After a handshake it is skew.
			if e.SessionID == "" {
				return probe(reasonUnknownCommand, 1), true
			}
			return auth(1), true
		}
	}
	return penalty{}, false
}

// commandUnread scores a connection whose opening command was never read,
// by why and by what it sent first.
func commandUnread(e audit.Event) (penalty, bool) {
	opening := e.Opening
	switch e.Reason {
	case audit.ReasonNoData:
		return penalty{track: trackProbe, reason: reasonEmpty, empty: true}, true
	case audit.ReasonDeadline:
		if len(opening) == 0 {
			// CEDAR clients speak first, so silence is never the broker's
			// doing, saturated or not.
			return penalty{track: trackProbe, reason: reasonSilent, weight: 2}, true
		}
		return penalty{track: trackProbe, reason: reasonStalled, weight: 1, saturable: true}, true
	case audit.ReasonProtocol:
		return penalty{track: trackProbe, reason: reasonNonCEDAR, weight: 5, detail: fingerprint(opening)}, true
	case audit.ReasonIO:
		if len(opening) == 0 {
			return penalty{track: trackProbe, reason: reasonEmpty, empty: true}, true
		}
		return penalty{track: trackProbe, reason: reasonPartial, weight: 1, saturable: true}, true
	}
	return penalty{}, false
}

// fingerprint names what a non-CEDAR opening looks like, for people reading
// the log and the journal.
func fingerprint(b []byte) string {
	switch {
	case len(b) >= 2 && b[0] == 0x16 && b[1] == 0x03:
		return "tls"
	case bytes.HasPrefix(b, []byte("SSH-")):
		return "ssh"
	}
	for _, m := range []string{"GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "CONN", "PATC", "TRAC", "PRI "} {
		if bytes.HasPrefix(b, []byte(m)) {
			return "http"
		}
	}
	return "other"
}

// vouches reports whether e is a command run as a real identity, which
// keeps its source from being locked out. READ is excluded because many
// pools grant it to anyone: if a READ command vouched, every scanner could
// exempt itself with one anonymous CCB_REQUEST first.
func vouches(e audit.Event) bool {
	if e.Type != audit.AuthzAllowed || e.Outcome != audit.Success || !e.Authenticated {
		return false
	}
	if !realIdentity(e.User, e.AuthMethod) {
		return false
	}
	for _, l := range e.Levels {
		switch strings.ToUpper(l) {
		case "READ", "ALLOW":
		default:
			return true
		}
	}
	return false
}

// teaches reports whether e, a command that vouches, also makes its source's
// block known (trust.go): it was authorized at DAEMON or an ADVERTISE_*
// level, as a registration, a proxy connect or a daemon's update is. A
// command at WRITE alone vouches but does not teach.
func teaches(e audit.Event) bool {
	for _, l := range e.Levels {
		if u := strings.ToUpper(l); u == "DAEMON" || strings.HasPrefix(u, "ADVERTISE_") {
			return true
		}
	}
	return false
}

// realIdentity reports whether user, authenticated by method, names someone:
// not anonymous, not unmapped, not merely claimed.
func realIdentity(user, method string) bool {
	switch strings.ToUpper(method) {
	case "", "CLAIMTOBE", "ANONYMOUS", "NONE":
		return false
	}
	if user == "" {
		return false
	}
	// HTCondor splits an identity at its last '@': alice@example.org@unmapped
	// is an unmapped one.
	name, domain := security.SplitFQU(user)
	return !strings.EqualFold(domain, security.UnmappedDomain) && !strings.EqualFold(name, "anonymous")
}

// eventEndpoint is the peer an event is about, as the limiter sees it. The
// connection, when cedar supplies it, says what the address cannot: that it
// arrived over a carrier -- and, while the carrier is not authorized, from
// where -- or through this broker's own upstream registration.
func (l *limiter) eventEndpoint(conn net.Conn, e audit.Event) endpoint {
	if conn != nil {
		return l.scoreEndpointOf(conn)
	}
	return l.endpointForString(e.Peer)
}

// observe scores e, or records it as vouching for its source.
func (r *reputation) observe(ctx context.Context, l *limiter, e audit.Event) {
	conn, _ := cedarserver.ConnFromContext(ctx)
	r.observeConn(l, conn, e)
}

// observeConn is observe for an event about conn, nil when cedar did not
// say. A handshake cut off part-way on a connection, or a stream of a pipe,
// just refused bytes at a class's or the broker's cap while its source held
// no more than its fair share is the broker's doing: it is not scored,
// whatever its source holds.
func (r *reputation) observeConn(l *limiter, conn net.Conn, e audit.Event) {
	if vouches(e) {
		ep := l.eventEndpoint(conn, e)
		r.vouch(ep)
		if teaches(e) {
			l.noteTrusted(ep, trustCauseCommand)
		}
		return
	}
	p, ok := penaltyFor(e)
	excused := ok && p.saturable && conn != nil && l.closedForCapacity(conn)
	if conn != nil && (e.Type == audit.HandshakeFailed || e.Type == audit.SessionResumeFailed) {
		// The connection's pending phase is over: nothing more about it
		// needs excusing.
		l.forgetCapacityClosed(conn)
	}
	if !ok || excused {
		return
	}
	r.score(l.eventEndpoint(conn, e), p)
}

// pendingSaturated reports the broker as saturated while more than half of
// srv's pending-connection allowance is in use.
func pendingSaturated(srv *cedarserver.Server) func() bool {
	return func() bool {
		limit := srv.MaxPendingConnections
		return limit > 0 && srv.Pending() > limit/2
	}
}
