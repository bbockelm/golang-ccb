package ccbserver

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// Carrier-port admission: a pipe opened on the HTTP carrier listener (a
// WebSocket upgrade, or an HTTPS carrier session) is admitted like a TCP
// connection, by the address the HTTP request came from: lockouts, the
// source's pending pipes (MaxPendingPipes, in place of the pending cap) and
// its pipe churn, and the class's and the broker's connect rates (not the
// source's own: one address may front a whole site). The pipe is pending
// until its peer is authorized or it closes. One that was established --
// not refused by the broker after admission -- and closes before it is
// authorized, within churnWindow of being established, spends a token of
// its source's pipe churn (limiter.spendPipeChurn): the larger budget while
// a real identity vouches for the source, and nothing for a pipe the
// broker's own deadline closed while the broker may be the slow one. While it is not authorized, CEDAR outcomes
// on its streams are scored against that address; once it is, the address is
// vouched for as by a live registration, and its streams count against their
// class only, since one pipe then fronts a whole cluster.

// Scoring of the carrier listener's own outcomes.
const (
	reasonBadToken      = "bad_token"      // auth: a carrier token the verifier refused
	reasonNoToken       = "no_token"       // auth: a carrier request with no token where one is required
	reasonNotCarrier    = "not_carrier"    // probe: a POST to the carrier path whose body is not a SYN
	reasonStreamOverrun = "stream_overrun" // probe: kept sending on a stream refused over the cap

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
// connection. It is saturable: a broker slow to read is not the peer's
// doing.
var silentPipePenalty = penalty{track: trackProbe, reason: reasonSilent, weight: 2, detail: carrierDetail, saturable: true}

// overrunPenalty scores a pipe not yet authorized that kept sending on a
// stream the broker had closed for being over the cap, well past what a
// CEDAR client sends before it reads the close.
var overrunPenalty = penalty{track: trackProbe, reason: reasonStreamOverrun, weight: 5, detail: carrierDetail}

// pipeAdmitter admits the carrier listener's pipes.
type pipeAdmitter struct {
	lim *limiter
	// maxUnauthPerSource caps the pipes from one source whose peers are not
	// yet authorized; 0 is no cap.
	maxUnauthPerSource int
	// holdPending keeps a pipe among its source's pending connections until
	// it is authorized. Off when pipes that are never authorized are
	// expected (probation off): they would hold the place for life.
	holdPending bool

	// churnWindow is how soon after it is established a pipe that closes
	// unauthorized spends its source's pipe churn: a pipe that lived longer
	// is not churn. 0 spends none, as with the probation off, where pipes
	// that are never authorized are expected. The server sets it from the
	// configured probation (Server.pipeProbation); newPipeAdmitter's is for
	// the default probation.
	churnWindow time.Duration

	mu     sync.Mutex
	unauth map[srcKey]int
	// scheds spreads the Retry-After of refusals at a source's own caps,
	// for the sources refused lately; a broker-wide schedule fed by one
	// source's refusals would set every source's Retry-After. A schedule
	// takes the cap's size at each refusal, so a reconfiguration applies.
	scheds *wscarrier.SourceSchedules
}

// churnSlack is added to the probation for churnWindow, so that a pipe the
// probation closes still counts.
const churnSlack = 10 * time.Second

func newPipeAdmitter(lim *limiter, maxUnauthPerSource int, holdPending bool) *pipeAdmitter {
	a := &pipeAdmitter{lim: lim, maxUnauthPerSource: maxUnauthPerSource, holdPending: holdPending,
		unauth: map[srcKey]int{}, scheds: wscarrier.NewSourceSchedules(nil, wscarrier.MaxSourceSchedules)}
	if holdPending {
		a.churnWindow = carrier.DefaultFirstStreamTimeout + churnSlack
	}
	return a
}

// admit is wscarrier.ListenConfig.Admit.
func (a *pipeAdmitter) admit(remote string) (wscarrier.Ticket, error) {
	ep := a.lim.endpointForString(remote)
	t := &pipeTicket{a: a, ep: ep}
	if ep.exempt || !ep.addr.IsValid() {
		return t, nil
	}
	// A locked-out source first, then the source's pipe churn and the caps
	// on what is held, and the connect token last, so a refusal for a cap
	// spends no token.
	if err := a.lim.rep.admit(ep); err != nil {
		return nil, err
	}
	if err := a.lim.pipeChurnRoom(ep); err != nil {
		var le *LimitError
		if errors.As(err, &le) {
			// The source's own rate, which all of a site behind one address
			// shares: refusals take their places on its tail.
			le.spreadWait()
		}
		return nil, err
	}
	key := keyIn(a.lim.policy().classify(ep.addr), ep.addr)
	a.mu.Lock()
	if a.maxUnauthPerSource > 0 && a.unauth[key] >= a.maxUnauthPerSource {
		a.mu.Unlock()
		e := &LimitError{
			What:   "unauthorized carrier pipes",
			Scope:  scopeSource.String(),
			Class:  key.class,
			Source: key.source,
			Limit:  fmt.Sprintf("%d at once", a.maxUnauthPerSource),
			Wait:   a.sourceRefused(key, a.maxUnauthPerSource),
		}
		a.lim.refusals.note(e)
		return nil, e
	}
	a.unauth[key]++
	a.mu.Unlock()
	t.unauthKey, t.holdsUnauth = key, true
	release, err := a.lim.admitCapacity(ep, false)
	if err != nil {
		a.freeUnauth(key)
		var le *LimitError
		if errors.As(err, &le) {
			if le.AtCap && le.Scope == scopeSource.String() {
				// The source's own pending-pipes or byte cap: its own
				// schedule, not the broker-wide one. Both are freed as the
				// source's pipes are authorized or close, so one schedule,
				// sized by its pending-pipes cap, serves both.
				le.AtCap, le.Wait = false, a.sourceRefused(key, a.lim.policy().classify(ep.addr).lim.MaxPendingPipes)
			}
			// This refusal will tell its peer a Retry-After: on a rate many
			// sources share, it takes its place on that rate's tail.
			le.spreadWait()
		}
		return nil, err
	}
	t.admitted = time.Now()
	t.acct = a.lim.newByteAccount(ep, carrierDetail)
	if a.holdPending {
		t.releasePending = release
	} else {
		release()
	}
	return t, nil
}

// sourceRefused is the Retry-After for a refusal at one of key's own caps,
// of capacity places: the next time on the source's own schedule.
func (a *pipeAdmitter) sourceRefused(key srcKey, capacity int) time.Duration {
	return a.scheds.Refuse(key.class+"\x00"+key.source, capacity)
}

// sourceHeld notes how long a pipe from a source refused lately held its
// places, for the source's schedule.
func (a *pipeAdmitter) sourceHeld(key srcKey, d time.Duration) {
	a.scheds.Held(key.class+"\x00"+key.source, d)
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

// expired is carrier.PipeHooks.Expired: the broker's own deadline is
// closing the pipe.
func (a *pipeAdmitter) expired(pipe net.Conn) {
	if t := ticketOfPipe(pipe); t != nil {
		t.mu.Lock()
		t.brokerClosed = true
		t.mu.Unlock()
	}
}

// overrun is carrier.PipeHooks.Overrun.
func (a *pipeAdmitter) overrun(pipe net.Conn) {
	if t := ticketOfPipe(pipe); t != nil && !t.isAuthorized() {
		a.lim.rep.score(t.ep, overrunPenalty)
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
	established    time.Time // when the pipe was established; zero if it never was
	brokerClosed   bool      // the broker's own deadline closed it (expired)
	releasePending func()
	holdsUnauth    bool
	unauthKey      srcKey
	releaseReg     func()
	admitted       time.Time // zero when the pipe counted against nothing
	// byCommand marks a pipe authorized by a command over it rather than by
	// a verified token, and realIdentity whether that command's peer
	// authenticated as a real identity (see realIdentity). Only a real
	// identity, or a token, vouches for the pipe's source.
	byCommand, realIdentity bool
}

// commandAuthorizes records, before the pipe is authorized by a command
// over it, whether the command's peer authenticated as a real identity.
func (t *pipeTicket) commandAuthorizes(real bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.authorized {
		t.byCommand, t.realIdentity = true, real
	}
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

// Authorized ends the pipe's pending phase. A pipe authorized by a verified
// token, or by a command from a real identity, vouches for its source for as
// long as it stays open, and for the class's VouchTime after; one authorized
// by CLAIMTOBE, say, does not.
func (t *pipeTicket) Authorized() {
	t.mu.Lock()
	if t.authorized || t.done {
		t.mu.Unlock()
		return
	}
	t.authorized = true
	// Vouch first: the source is vouched for no later than its pending
	// place is freed.
	if !t.ep.exempt && t.ep.addr.IsValid() && (!t.byCommand || t.realIdentity) {
		t.releaseReg = t.a.lim.rep.registered(t.ep)
	}
	t.releaseHeldLocked()
	t.mu.Unlock()
}

// Established is wscarrier.EstablishedTicket's: the broker refused the
// pipe nothing after admitting it.
func (t *pipeTicket) Established() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.established.IsZero() && !t.done {
		t.established = time.Now()
	}
}

// Done returns whatever the pipe still holds. A pipe that was established
// and closed within the admitter's churnWindow, before it was authorized,
// spends a token of its source's pipe churn (limiter.spendPipeChurn, which
// knows whether the broker's deadline or the peer closed it); one the
// broker refused after admitting it does not.
func (t *pipeTicket) Done() {
	t.mu.Lock()
	if t.done {
		t.mu.Unlock()
		return
	}
	t.done = true
	churned := !t.authorized && !t.established.IsZero() && t.a.churnWindow > 0 &&
		time.Since(t.established) <= t.a.churnWindow
	brokerClosed := t.brokerClosed
	// A pipe closed because the broker refused it bytes at a class's or the
	// broker's cap (pending_bytes.go) was closed by the broker, and the
	// refusal is itself the crowding spendPipeChurn excuses a broker-closed
	// pipe for: it spends nothing.
	capacity := t.acct.refusedForCapacity()
	t.releaseHeldLocked()
	reg := t.releaseReg
	t.releaseReg = nil
	t.mu.Unlock()
	if reg != nil {
		reg()
	}
	if churned && !capacity {
		t.a.lim.spendPipeChurn(t.ep, brokerClosed)
	}
}

func (t *pipeTicket) releaseHeldLocked() {
	t.acct.close()
	if !t.admitted.IsZero() {
		t.a.sourceHeld(t.unauthKey, time.Since(t.admitted))
		t.admitted = time.Time{}
	}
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
