package ccbserver

import (
	"fmt"
	"net"
	"sync"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// Carrier-port admission: a pipe opened on the HTTP carrier listener (a
// WebSocket upgrade, or an HTTPS carrier session) is admitted like a TCP
// connection, by the address the HTTP request came from: lockouts, the
// connect rate and the per-source pending cap. The pipe is pending until its
// peer is authorized or it closes. While it is not authorized, CEDAR outcomes
// on its streams are scored against that address; once it is, the address is
// vouched for as by a live registration, and its streams count against their
// class only, since one pipe then fronts a whole cluster.

// Scoring of the carrier listener's own outcomes.
const (
	reasonBadToken    = "bad_token"    // auth: a carrier token the verifier refused
	reasonNoToken     = "no_token"     // auth: a carrier request with no token where one is required
	reasonNotCarrier  = "not_carrier"  // probe: a request on the carrier path that is no carrier request
	reasonStreamFlood = "stream_flood" // probe: kept refused streams open on a pipe not yet authorized

	// carrierDetail is the detail recorded for the carrier's own outcomes,
	// in place of an authentication method or a fingerprint.
	carrierDetail = "carrier"
)

// rejectionPenalty maps a carrier request refused for its credential or its
// form to what it scores.
func rejectionPenalty(why wscarrier.Rejection) (penalty, bool) {
	switch why {
	case wscarrier.RejectBadToken:
		return penalty{track: trackAuth, reason: reasonBadToken, weight: 2, detail: carrierDetail}, true
	case wscarrier.RejectNoToken:
		return penalty{track: trackAuth, reason: reasonNoToken, weight: 1, detail: carrierDetail}, true
	case wscarrier.RejectNotCarrier:
		return penalty{track: trackProbe, reason: reasonNotCarrier, weight: 1, detail: carrierDetail}, true
	case wscarrier.RejectTooLarge:
		p := tooLargePenalty
		p.detail = carrierDetail
		return p, true
	}
	return penalty{}, false
}

// silentPipePenalty scores a pipe closed by the first-bytes deadline: it held
// a carrier open and sent no command over it, as reasonSilent does a
// connection.
var silentPipePenalty = penalty{track: trackProbe, reason: reasonSilent, weight: 2, detail: carrierDetail}

// floodPenalty scores a pipe not yet authorized that kept streams open past
// its cap after the broker closed them: nothing an inside broker does.
var floodPenalty = penalty{track: trackProbe, reason: reasonStreamFlood, weight: 5, detail: carrierDetail}

// pipeAdmitter admits the carrier listener's pipes.
type pipeAdmitter struct {
	lim *limiter
	// maxUnauthPerSource caps the pipes from one source whose peers are not
	// yet authorized; 0 is no cap.
	maxUnauthPerSource int

	mu     sync.Mutex
	unauth map[srcKey]int
}

func newPipeAdmitter(lim *limiter, maxUnauthPerSource int) *pipeAdmitter {
	return &pipeAdmitter{lim: lim, maxUnauthPerSource: maxUnauthPerSource, unauth: map[srcKey]int{}}
}

// admit is wscarrier.ListenConfig.Admit.
func (a *pipeAdmitter) admit(remote string) (wscarrier.Ticket, error) {
	ep := a.lim.endpointForString(remote)
	t := &pipeTicket{a: a, ep: ep}
	if ep.exempt || !ep.addr.IsValid() {
		return t, nil
	}
	release, err := a.lim.admitEndpoint(ep)
	if err != nil {
		return nil, err
	}
	t.releasePending = release
	t.acct = a.lim.newByteAccount(ep, carrierDetail)
	key := keyIn(a.lim.policy().classify(ep.addr), ep.addr)
	a.mu.Lock()
	if a.maxUnauthPerSource > 0 && a.unauth[key] >= a.maxUnauthPerSource {
		a.mu.Unlock()
		release()
		t.acct.close()
		e := &LimitError{
			What:   "unauthorized carrier pipes",
			Scope:  scopeSource.String(),
			Class:  key.class,
			Source: key.source,
			Limit:  fmt.Sprintf("%d at once", a.maxUnauthPerSource),
			AtCap:  true,
		}
		a.lim.refusals.note(e)
		return nil, e
	}
	a.unauth[key]++
	a.mu.Unlock()
	t.unauthKey, t.holdsUnauth = key, true
	return t, nil
}

// screen is wscarrier.ListenConfig.Screen: it refuses a locked-out source.
func (a *pipeAdmitter) screen(remote string) error {
	ep := a.lim.endpointForString(remote)
	if ep.exempt {
		return nil
	}
	return a.lim.rep.admit(ep)
}

// rejected is wscarrier.ListenConfig.Rejected.
func (a *pipeAdmitter) rejected(remote string, why wscarrier.Rejection) {
	if p, ok := rejectionPenalty(why); ok {
		a.lim.rep.score(a.lim.endpointForString(remote), p)
	}
}

// silent is carrier.PipeHooks.Silent: a pipe the first-bytes deadline closes
// scores as a probe for the address it was opened from.
func (a *pipeAdmitter) silent(pipe net.Conn) {
	if t := ticketOfPipe(pipe); t != nil && !t.isAuthorized() {
		a.lim.rep.score(t.ep, silentPipePenalty)
	}
}

// flooded is carrier.PipeHooks.Flooded.
func (a *pipeAdmitter) flooded(pipe net.Conn) {
	if t := ticketOfPipe(pipe); t != nil && !t.isAuthorized() {
		a.lim.rep.score(t.ep, floodPenalty)
	}
}

func (a *pipeAdmitter) freeUnauth(key srcKey) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n := a.unauth[key] - 1; n > 0 {
		a.unauth[key] = n
	} else {
		delete(a.unauth, key)
	}
}

// unauthorizedFrom is how many pipes from the source at ip are not yet
// authorized, for tests.
func (a *pipeAdmitter) unauthorizedFrom(ip string) int {
	ep := a.lim.endpointForString(ip)
	key := keyIn(a.lim.policy().classify(ep.addr), ep.addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unauth[key]
}

// pipeTicket is one admitted pipe: the address it was opened from, and what
// it holds until it is authorized or closes.
type pipeTicket struct {
	a  *pipeAdmitter
	ep endpoint

	// acct is what the pipe holds until it is authorized or closes; nil for
	// a pipe counted against nothing.
	acct *byteAccount

	mu             sync.Mutex
	authorized     bool
	done           bool
	releasePending func()
	holdsUnauth    bool
	unauthKey      srcKey
	releaseReg     func()
}

// Reserve and Release count the bytes the pipe's transport holds for it
// until it is authorized (see byteAccount).
func (t *pipeTicket) Reserve(n int) error { return t.acct.Reserve(n) }
func (t *pipeTicket) Release(n int)       { t.acct.Release(n) }

func (t *pipeTicket) isAuthorized() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.authorized
}

// Authorized ends the pipe's pending phase and vouches for its source for as
// long as it stays open, and for the class's VouchTime after.
func (t *pipeTicket) Authorized() {
	t.mu.Lock()
	if t.authorized || t.done {
		t.mu.Unlock()
		return
	}
	t.authorized = true
	t.releaseHeldLocked()
	if !t.ep.exempt && t.ep.addr.IsValid() {
		t.releaseReg = t.a.lim.rep.registered(t.ep)
	}
	t.mu.Unlock()
}

// Done returns whatever the pipe still holds.
func (t *pipeTicket) Done() {
	t.mu.Lock()
	if t.done {
		t.mu.Unlock()
		return
	}
	t.done = true
	t.releaseHeldLocked()
	reg := t.releaseReg
	t.releaseReg = nil
	t.mu.Unlock()
	if reg != nil {
		reg()
	}
}

func (t *pipeTicket) releaseHeldLocked() {
	t.acct.close()
	if t.releasePending != nil {
		t.releasePending()
		t.releasePending = nil
	}
	if t.holdsUnauth {
		t.holdsUnauth = false
		t.a.freeUnauth(t.unauthKey)
	}
}

// pipeBudget is carrier.WithPreAuthBudget's budget: the account of the
// pipe's admission, which counts nothing once the pipe is authorized.
func pipeBudget(pipe net.Conn) carrier.Budget {
	if t := ticketOfPipe(pipe); t != nil && t.acct != nil {
		return t.acct
	}
	return nil
}

// ticketOfPipe is the admission a carrier pipe carries, if this broker's
// carrier listener admitted it.
func ticketOfPipe(pipe net.Conn) *pipeTicket {
	tk, ok := pipe.(wscarrier.Ticketed)
	if !ok {
		return nil
	}
	t, _ := tk.Ticket().(*pipeTicket)
	return t
}

// pipeTicketOf is the admission of the carrier pipe a stream arrived on, if
// it arrived on one this broker's carrier listener admitted.
func pipeTicketOf(conn net.Conn) *pipeTicket {
	pipe, ok := carrier.PipeOf(conn)
	if !ok {
		return nil
	}
	return ticketOfPipe(pipe)
}
