package ccbserver

import (
	"net"
	"sync"
)

// Bytes held before authorization.
//
// The broker counts the bytes it holds for connections and carrier pipes that
// are not yet authorized, per source, per class and broker-wide, as it counts
// pending connections, and caps each (ClassLimits.MaxPendingBytes,
// MaxPendingBytesClass, TotalLimits.MaxPendingBytes). One byteAccount holds
// what one pipe or connection holds. Counted now:
//
//   - an HTTPS carrier session's receive and send buffers, and each request
//     body while it is read (transport/httpcarrier);
//   - yamux's receive buffers for the streams of a carrier pipe, including
//     streams refused over the stream cap until they are drained
//     (transport/carrier).
//
// A WebSocket pipe holds no message buffers of its own: what its peer sends
// lands in yamux's buffers, which are counted.
//
// A pending connection's CEDAR frame buffers are held inside the cedar
// library. receiveBudget is the budget for them, for a cedar whose server
// takes one (server.Server.ReceiveBudget); New wires it in.
//
// A pipe's account closes when the pipe is authorized or closes, returning
// everything it holds; it then counts nothing more.

// kindPendingBytes counts the bytes held for what is not yet authorized.
const kindPendingBytes limitKind = "pending bytes"

// The share of TotalLimits.MaxPendingBytes in use at which the broker starts
// to economise: at pendingBytesTightAt (one half) new HTTPS carrier sessions
// get small buffers and handshakes cut off part-way stop scoring, and at
// pendingBytesRefuseAt (seven eighths) new connections and pipes are refused,
// leaving the rest for those already admitted to finish authorizing.
const (
	pendingBytesTightNum, pendingBytesTightDen   = 1, 2
	pendingBytesRefuseNum, pendingBytesRefuseDen = 7, 8
)

// byteCapPenalty scores a pipe or connection refused a buffer because its
// source held its whole MaxPendingBytes. A pipe from a legitimate inside
// broker holds a small fraction of the per-source cap, so a source reaches
// it only by holding many pipes that each hold a lot.
var byteCapPenalty = penalty{track: trackProbe, reason: reasonByteCap, weight: 2}

// reasonByteCap is the probe reason for byteCapPenalty.
const reasonByteCap = "byte_cap"

// byteBudget is a budget for receive buffers, in the shape cedar's
// stream.ReceiveBudget has.
type byteBudget interface {
	Reserve(n int) error
	Release(n int)
}

var _ byteBudget = (*byteAccount)(nil)

// byteAccount is what one pipe or connection holds before it is authorized,
// counted against its source, its class and the broker.
type byteAccount struct {
	l      *limiter
	ep     endpoint
	keys   []countKey
	detail string // the penalty's detail when it reaches its source's cap

	mu     sync.Mutex
	held   int64
	closed bool
	scored bool
}

// newByteAccount returns an account for what ep holds, or nil for an exempt
// endpoint, which is counted against nothing.
func (l *limiter) newByteAccount(ep endpoint, detail string) *byteAccount {
	if ep.exempt {
		return nil
	}
	return &byteAccount{l: l, ep: ep, keys: l.pendingBytesKeys(ep), detail: detail}
}

// pendingBytesKeys are the counters what ep holds is counted in.
func (l *limiter) pendingBytesKeys(ep endpoint) []countKey {
	c := l.policy().classify(ep.addr)
	var keys []countKey
	if !ep.noSource && ep.addr.IsValid() {
		keys = append(keys, countKey{kind: kindPendingBytes, scope: scopeSource, class: c.name, source: sourceKey(c, ep.addr)})
	}
	return append(keys,
		countKey{kind: kindPendingBytes, scope: scopeClass, class: c.name},
		countKey{kind: kindPendingBytes, scope: scopeTotal})
}

// Reserve counts n more bytes held, or refuses them with a *LimitError if
// they would take the source, its class or the broker past its cap. A
// refusal at the source's own cap scores the source, once per account, and
// is not Busy: the source itself holds the bytes. A refusal at the class or
// broker-wide cap is Busy. A closed account counts nothing and refuses
// nothing.
func (a *byteAccount) Reserve(n int) error {
	if a == nil || n <= 0 {
		return nil
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	err := a.l.reserveBytes(a.keys, int64(n))
	score := false
	if err == nil {
		a.held += int64(n)
	} else if err.Scope == scopeSource.String() && !a.scored {
		a.scored, score = true, true
	}
	a.mu.Unlock()
	if err == nil {
		return nil
	}
	a.l.refusals.note(err)
	if score {
		p := byteCapPenalty
		p.detail = a.detail
		a.l.rep.score(a.ep, p)
	}
	return err
}

// Release counts n fewer bytes held. It never takes the account below zero,
// so bytes reserved before the account closed may be released after.
func (a *byteAccount) Release(n int) {
	if a == nil || n <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	m := min(int64(n), a.held)
	a.held -= m
	a.l.releaseBytes(a.keys, m)
}

// close returns everything the account holds; from then on it counts
// nothing. Safe to call more than once.
func (a *byteAccount) close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	a.closed = true
	a.l.releaseBytes(a.keys, a.held)
	a.held = 0
}

// byteCap is the cap on the counter k under p; 0 is none.
func byteCap(p *policy, k countKey) int64 {
	switch k.scope {
	case scopeTotal:
		return p.limits.Total.MaxPendingBytes
	case scopeSource:
		if c := p.class(k.class); c != nil {
			return c.lim.MaxPendingBytes
		}
	case scopeClass:
		if c := p.class(k.class); c != nil {
			return c.lim.MaxPendingBytesClass
		}
	}
	return 0
}

// class returns the class named name, or nil if there is none: a reconfig
// may have removed the class an account was opened in.
func (p *policy) class(name string) *compiledClass {
	if name == p.def.name {
		return p.def
	}
	for _, c := range p.classes {
		if c.name == name {
			return c
		}
	}
	return nil
}

// reserveBytes adds n to every counter in keys, or to none and returns why.
func (l *limiter) reserveBytes(keys []countKey, n int64) *LimitError {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if c := byteCap(l.pol, k); c > 0 && l.bytes[k]+n > c {
			return &LimitError{
				What:   string(kindPendingBytes),
				Scope:  k.scope.String(),
				Class:  k.class,
				Source: k.source,
				Limit:  byteText(float64(c)) + " at once",
				AtCap:  k.scope != scopeSource,
			}
		}
	}
	for _, k := range keys {
		l.bytes[k] += n
	}
	l.publishPendingBytesLocked()
	return nil
}

func (l *limiter) releaseBytes(keys []countKey, n int64) {
	if n <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if v := l.bytes[k] - n; v > 0 {
			l.bytes[k] = v
		} else {
			delete(l.bytes, k)
		}
	}
	l.publishPendingBytesLocked()
}

func (l *limiter) publishPendingBytesLocked() {
	l.refusals.stats.gaugeSet(gaugePendingBytes, l.bytes[countKey{kind: kindPendingBytes, scope: scopeTotal}])
}

// pendingBytesTotal is the bytes held broker-wide, and the cap on them.
func (l *limiter) pendingBytesTotal() (held, limit int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bytes[countKey{kind: kindPendingBytes, scope: scopeTotal}], l.pol.limits.Total.MaxPendingBytes
}

// pendingBytesTight reports whether at least half the broker-wide budget is
// in use.
func (l *limiter) pendingBytesTight() bool {
	held, limit := l.pendingBytesTotal()
	return limit > 0 && held*pendingBytesTightDen >= limit*pendingBytesTightNum
}

// pendingBytesRefusal refuses a new connection or pipe from ep while its
// source or class holds its whole byte cap, or the broker seven eighths of
// its own. It is a refusal for capacity: it never scores.
func (l *limiter) pendingBytesRefusal(ep endpoint) *LimitError {
	keys := l.pendingBytesKeys(ep)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		c := byteCap(l.pol, k)
		if c <= 0 {
			continue
		}
		at := c
		if k.scope == scopeTotal {
			at = c / pendingBytesRefuseDen * pendingBytesRefuseNum
		}
		if l.bytes[k] < at {
			continue
		}
		e := &LimitError{
			What:   string(kindPendingBytes),
			Scope:  k.scope.String(),
			Class:  k.class,
			Source: k.source,
			Limit:  byteText(float64(at)) + " at once",
			AtCap:  true,
		}
		if e.Source == "" {
			e.Source = firstSource([]endpoint{ep})
		}
		return e
	}
	return nil
}

// receiveBudget is the budget a pending connection's CEDAR frame buffers are
// counted against, for cedar's server.Server.ReceiveBudget: the pipe's own
// account for a stream over a carrier pipe not yet authorized, so that its
// buffers stop counting when the pipe is authorized; a fresh account for
// anything else; nil for an exempt connection.
//
// It returns a nil interface, never a nil *byteAccount in one, so a caller
// that hands the result to cedar as a stream.ReceiveBudget gets nil for "no
// budget".
func (l *limiter) receiveBudget(conn net.Conn) byteBudget {
	if t := pipeTicketOf(conn); t != nil && !t.isAuthorized() {
		if t.acct == nil {
			return nil
		}
		return t.acct
	}
	a := l.newByteAccount(l.endpointOf(conn), "")
	if a == nil {
		return nil
	}
	return a
}
