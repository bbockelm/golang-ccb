package ccbserver

import (
	"fmt"
	"time"
)

// HTTPS carrier allowances.
//
// An HTTPS carrier session costs the broker more than a WebSocket pipe, so
// a source not known to authorize (trust.go) may hold only so many at once.
// It starts at httpsStartAllowance, and earns more: its allowance doubles
// each time one of its HTTPS sessions is authorized as a real identity, up
// to its class's ClassLimits.HTTPSSessions; halves for each hour without
// such an authorization, down to the start more than the sessions it holds
// authorized; and, when one of its sessions is closed for not being
// authorized in time (the probation or the first-bytes deadline), falls to
// that floor, if it is above it. A source that is mostly working is never
// shut out by its own decay or by one expiry.
//
// A source in a known block is held to nothing of its own until the HTTPS
// session limit is three quarters full: a site behind one TLS-intercepting
// proxy may use capacity nobody else needs. Past that it may hold a fair
// share of the limit among the known sources holding sessions, and never
// less than its class's cap.
//
// A session over an allowance is refused 503 with a Retry-After from the
// source's own schedule. It is a refusal for capacity and is never scored.

// httpsStartAllowance is the HTTPS sessions a source in a block not known may
// hold at first.
const httpsStartAllowance = 4

// httpsAllowanceDecay is how long without an authorization halves an
// allowance.
const httpsAllowanceDecay = time.Hour

// knownRefusalLogEvery bounds the warning that a known source was refused
// an HTTPS session.
const knownRefusalLogEvery = time.Minute

// httpsAllowance is one source's HTTPS sessions and allowance.
type httpsAllowance struct {
	held int
	// heldKnown counts the sessions admitted while the source was known,
	// and authHeld those authorized as a real identity.
	heldKnown, authHeld int
	limit               int       // the allowance, at least the start once set
	since               time.Time // the last authorization, or the last halving since
}

// current is the allowance at now, at least start, halved for each
// httpsAllowanceDecay since the last authorization while above floor, and
// never by decay to below it.
func (h *httpsAllowance) current(now time.Time, start, floor int) int {
	if h.limit <= start {
		h.limit, h.since = start, now
		return start
	}
	floor = max(floor, start)
	for h.limit > floor && now.Sub(h.since) >= httpsAllowanceDecay {
		h.limit = max(h.limit/2, floor)
		h.since = h.since.Add(httpsAllowanceDecay)
	}
	return h.limit
}

// startAllowance is where an unknown source's allowance starts, for a class
// cap of c.
func startAllowance(c int) int { return min(httpsStartAllowance, c) }

// floor is the least the allowance of an unknown source with allowance h
// falls to, for a class cap of c: the start more than the sessions it holds
// authorized, so a source that is mostly working is never shut out by its
// own decay.
func (h *httpsAllowance) floor(c int) int {
	return min(c, max(startAllowance(c), h.authHeld+httpsStartAllowance))
}

// holdHTTPSLocked takes a place for an HTTPS session from key, of class c,
// or refuses it: over the source's allowance, or, under pressure, over the
// unknown tier's slice of the HTTPS session limit. The caller holds a.mu.
func (a *pipeAdmitter) holdHTTPSLocked(c *compiledClass, key srcKey, unknown, active bool, share int) *LimitError {
	now := a.clock()
	a.sweepHTTPSLocked(now)
	h := a.https[key]
	held := 0
	if h != nil {
		held = h.held
	}
	if allow, limited := a.httpsAllowanceLocked(c, h, unknown, now); limited && held >= allow {
		a.lim.refusals.stats.inc(statHTTPSAllowanceRefusals)
		if !unknown {
			a.warnKnownRefusalLocked(key, held, allow, now)
		}
		return &LimitError{
			What:   "HTTPS carrier sessions",
			Scope:  scopeSource.String(),
			Class:  key.class,
			Source: key.source,
			Limit:  fmt.Sprintf("%d at once, an allowance of up to %d", allow, max(allow, c.lim.HTTPSSessions)),
			Wait:   a.httpsScheds.Refuse(key.class+"\x00"+key.source, allow),
			tier:   tierName(unknown),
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
	} else {
		if h.heldKnown == 0 {
			a.httpsKnownHolders++
		}
		h.heldKnown++
	}
	return nil
}

// httpsAllowanceLocked is how many HTTPS sessions the source with allowance
// h (nil for none yet) may hold, and whether it is held to any. The caller
// holds a.mu.
func (a *pipeAdmitter) httpsAllowanceLocked(c *compiledClass, h *httpsAllowance, unknown bool, now time.Time) (int, bool) {
	classCap := c.lim.HTTPSSessions
	if classCap <= 0 {
		return 0, false
	}
	if unknown {
		if h == nil {
			return startAllowance(classCap), true
		}
		return min(h.current(now, startAllowance(classCap), h.floor(classCap)), classCap), true
	}
	if a.maxHTTPS <= 0 || !overPressure(int64(a.httpsTotal+1), int64(a.maxHTTPS)) {
		return 0, false
	}
	holders := a.httpsKnownHolders
	if h == nil || h.heldKnown == 0 {
		holders++ // the source itself, about to hold one
	}
	return max(classCap, a.maxHTTPS/max(holders, 1)), true
}

// warnKnownRefusalLocked logs, at most every knownRefusalLogEvery, that a
// source in a known block was refused an HTTPS session. The caller holds
// a.mu.
func (a *pipeAdmitter) warnKnownRefusalLocked(key srcKey, held, allow int, now time.Time) {
	if a.lim.log == nil || (!a.knownWarned.IsZero() && now.Sub(a.knownWarned) < knownRefusalLogEvery) {
		return
	}
	a.knownWarned = now
	a.lim.log.Warn("HTTPS carrier session refused to a source in a known block: the HTTPS session limit is three quarters full and the source holds its fair share",
		"source", key.source, "class", key.class, "held", held, "share", allow,
		"limit_knob", "CCB_CARRIER_HTTPS_MAX_SESSIONS")
}

// releaseHTTPS gives back the place of t, an HTTPS session, held for d (0
// for one refused before it was used).
func (a *pipeAdmitter) releaseHTTPS(t *pipeTicket, d time.Duration) {
	key := t.unauthKey
	a.mu.Lock()
	if h := a.https[key]; h != nil {
		if h.held > 0 {
			h.held--
		}
		if !t.unknown && h.heldKnown > 0 {
			if h.heldKnown--; h.heldKnown == 0 {
				a.httpsKnownHolders--
			}
		}
		if t.httpsAuthed && h.authHeld > 0 {
			h.authHeld--
		}
	}
	t.httpsReleased = true
	a.httpsTotal--
	if t.unknown {
		a.httpsUnknown--
	}
	a.mu.Unlock()
	if d > 0 {
		a.httpsSched.Held(d)
		a.httpsScheds.Held(key.class+"\x00"+key.source, d)
	}
}

// authorizedHTTPS doubles the allowance of the source of t, an HTTPS session
// just authorized as a real identity, up to its class's cap, and counts the
// session among those the source holds authorized.
func (a *pipeAdmitter) authorizedHTTPS(t *pipeTicket) {
	classCap := a.lim.policy().classify(t.ep.addr).lim.HTTPSSessions
	now := a.clock()
	a.mu.Lock()
	defer a.mu.Unlock()
	h := a.https[t.unauthKey]
	if h == nil || t.httpsReleased {
		return // the session has already ended
	}
	t.httpsAuthed = true
	h.authHeld++
	if classCap <= 0 {
		return
	}
	h.limit = min(h.current(now, startAllowance(classCap), h.floor(classCap))*2, classCap)
	h.since = now
}

// failedHTTPS starts the allowance of the source of t again, if t is an HTTPS
// session closed for not being authorized in time: down to the start more
// than the sessions the source holds authorized, never up.
func (a *pipeAdmitter) failedHTTPS(t *pipeTicket) {
	t.mu.Lock()
	https := t.https
	t.mu.Unlock()
	if !https {
		return
	}
	classCap := a.lim.policy().classify(t.ep.addr).lim.HTTPSSessions
	now := a.clock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if h := a.https[t.unauthKey]; h != nil && classCap > 0 {
		cur := h.current(now, startAllowance(classCap), h.floor(classCap))
		h.limit = max(startAllowance(classCap), min(cur, h.authHeld+httpsStartAllowance))
		h.since = now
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
		if h.held == 0 && h.current(now, httpsStartAllowance, httpsStartAllowance) <= httpsStartAllowance {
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
		if h.current(now, httpsStartAllowance, httpsStartAllowance) > httpsStartAllowance {
			n++
		}
	}
	return n
}
