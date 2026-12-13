package ccbserver

import (
	"fmt"
	"time"
)

// HTTPS carrier allowances.
//
// An HTTPS carrier session costs the broker more than a WebSocket pipe, so
// each source may hold only so many at once: its class's
// ClassLimits.HTTPSSessions. A source in a block not known to authorize
// (trust.go) starts lower, at httpsStartAllowance, and earns the rest: its
// allowance doubles each time one of its HTTPS sessions is authorized, up to
// the class's cap; halves for each hour without such an authorization, down
// to the start; and goes back to the start when one of its sessions is
// closed for not being authorized in time (the probation or the first-bytes
// deadline). A source in a known block may hold the class's cap from the
// start.
//
// A session over the allowance is refused 503 with a Retry-After from the
// source's own schedule. It is a refusal for capacity and is never scored.

// httpsStartAllowance is the HTTPS sessions a source in a block not known may
// hold at first.
const httpsStartAllowance = 4

// httpsAllowanceDecay is how long without an authorization halves an
// allowance.
const httpsAllowanceDecay = time.Hour

// httpsAllowance is one source's HTTPS sessions and allowance.
type httpsAllowance struct {
	held  int
	limit int       // the allowance, at least the start once set
	since time.Time // the last authorization, or the last halving since
}

// current is the allowance at now, halved for each httpsAllowanceDecay since
// the last authorization, never below start.
func (h *httpsAllowance) current(now time.Time, start int) int {
	if h.limit <= start {
		h.limit, h.since = start, now
		return start
	}
	for h.limit > start && now.Sub(h.since) >= httpsAllowanceDecay {
		h.limit = max(h.limit/2, start)
		h.since = h.since.Add(httpsAllowanceDecay)
	}
	return h.limit
}

// startAllowance is where an unknown source's allowance starts, for a class
// cap of c.
func startAllowance(c int) int { return min(httpsStartAllowance, c) }

// holdHTTPSLocked takes a place for an HTTPS session from key, of class c,
// or refuses it: over the source's allowance, or, under pressure, over the
// unknown tier's slice of the HTTPS session limit. The caller holds a.mu.
func (a *pipeAdmitter) holdHTTPSLocked(c *compiledClass, key srcKey, unknown, active bool, share int) *LimitError {
	now := a.clock()
	a.sweepHTTPSLocked(now)
	h := a.https[key]
	if c.lim.HTTPSSessions > 0 {
		classCap := c.lim.HTTPSSessions
		allow := classCap
		if unknown {
			start := startAllowance(classCap)
			allow = start
			if h != nil {
				allow = min(h.current(now, start), classCap)
			}
		}
		held := 0
		if h != nil {
			held = h.held
		}
		if held >= allow {
			a.lim.refusals.stats.inc(statHTTPSAllowanceRefusals)
			return &LimitError{
				What:   "HTTPS carrier sessions",
				Scope:  scopeSource.String(),
				Class:  key.class,
				Source: key.source,
				Limit:  fmt.Sprintf("%d at once, an allowance of up to %d", allow, classCap),
				Wait:   a.httpsScheds.Refuse(key.class+"\x00"+key.source, allow),
				tier:   tierName(unknown),
			}
		}
	}
	if active && unknown && a.maxHTTPS > 0 && overPressure(int64(a.httpsTotal+1), int64(a.maxHTTPS)) {
		slice := unknownSlice(int64(a.maxHTTPS), share)
		if int64(a.httpsUnknown+1) > slice {
			e := tierRefusal("HTTPS carrier sessions", scopeTier, key.class, key.source, slice, int64(a.maxHTTPS), false)
			// The HTTPS session limit's own schedule, not the one for
			// pipes not yet authorized.
			e.AtCap, e.Wait = false, a.httpsSched.Refuse()
			return e
		}
	}
	if h == nil {
		h = &httpsAllowance{}
		a.https[key] = h
	}
	h.held++
	a.httpsTotal++
	if unknown {
		a.httpsUnknown++
	}
	return nil
}

// releaseHTTPS gives back an HTTPS session's place, held for d (0 for one
// refused before it was used).
func (a *pipeAdmitter) releaseHTTPS(key srcKey, unknown bool, d time.Duration) {
	a.mu.Lock()
	if h := a.https[key]; h != nil && h.held > 0 {
		h.held--
	}
	a.httpsTotal--
	if unknown {
		a.httpsUnknown--
	}
	a.mu.Unlock()
	if d > 0 {
		a.httpsSched.Held(d)
		a.httpsScheds.Held(key.class+"\x00"+key.source, d)
	}
}

// authorizedHTTPS doubles the allowance of the source of t, an HTTPS session
// just authorized, up to its class's cap.
func (a *pipeAdmitter) authorizedHTTPS(t *pipeTicket) {
	classCap := a.lim.policy().classify(t.ep.addr).lim.HTTPSSessions
	if classCap <= 0 {
		return
	}
	now := a.clock()
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.https[t.unauthKey]
	if h == nil {
		return
	}
	start := startAllowance(classCap)
	h.limit = min(max(h.current(now, start), start)*2, classCap)
	h.since = now
}

// failedHTTPS starts the allowance of the source of t again, if t is an HTTPS
// session that was closed for not being authorized in time.
func (a *pipeAdmitter) failedHTTPS(t *pipeTicket) {
	t.mu.Lock()
	https := t.https
	t.mu.Unlock()
	if !https {
		return
	}
	now := a.clock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if h := a.https[t.unauthKey]; h != nil {
		h.limit, h.since = 0, now
	}
	a.lim.refusals.stats.inc(statHTTPSAllowanceResets)
}

// sweepHTTPSLocked forgets, at most once a minute, the sources holding no
// HTTPS session whose allowance is back at the start. The caller holds a.mu.
func (a *pipeAdmitter) sweepHTTPSLocked(now time.Time) {
	if now.Sub(a.httpsSwept) < time.Minute {
		return
	}
	a.httpsSwept = now
	for k, h := range a.https {
		if h.held == 0 && h.current(now, httpsStartAllowance) <= httpsStartAllowance {
			delete(a.https, k)
		}
	}
}

// httpsRaised counts the sources whose HTTPS allowance is above the start,
// for the collector ad.
func (a *pipeAdmitter) httpsRaised() int {
	now := a.clock()
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, h := range a.https {
		if h.current(now, httpsStartAllowance) > httpsStartAllowance {
			n++
		}
	}
	return n
}
