package ccbserver

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bbockelm/golang-ccb/transport/carrier"
)

// Bytes held before authorization.
//
// The broker counts the bytes it holds for carrier pipes that are not yet
// authorized, and for pending CEDAR connections, per source, per class and broker-wide, as it counts pending
// connections, and caps each (ClassLimits.MaxPendingBytes,
// MaxPendingBytesClass, TotalLimits.MaxPendingBytes). One byteAccount holds
// what one pipe or connection holds. Counted now:
//
//   - an HTTPS carrier session's receive and send buffers, and each request
//     body while it is read (transport/httpcarrier);
//   - yamux's receive buffers for the streams of a carrier pipe, including
//     streams refused over the stream cap until they are drained
//     (transport/carrier);
//   - a pending CEDAR connection's frame buffers, held inside the cedar
//     library (receiveBudget, as server.Server.ReceiveBudget): a TCP
//     connection's against its source, a stream's over a pipe not yet
//     authorized against its pipe's account.
//
// A WebSocket pipe holds no message buffers of its own: what its peer sends
// lands in yamux's buffers, which are counted.
//
// A pipe's account closes when the pipe is authorized or closes, returning
// everything it holds; it then counts nothing more.
//
// Streams over carrier pipes are not counted here, nor against the class's
// pending cap: a stream over an unauthorized pipe is its pipe's, and a stream
// over an authorized one is authorized traffic, bounded by cedar's own limit
// on pending connections.
//
// Fair share. Near a class's or the broker's cap, the sources holding the
// most give way to the rest: a source's fair share of a cap is the cap divided
// by one more than the number of sources holding bytes against it, counting
// the source itself, and at least pendingBytesFairFloor. From seven eighths
// of the cap (pendingBytesSoftLimit), a source holding more than its fair
// share is refused new connections, new pipes and further bytes, unless it is
// vouched for; others are admitted, and get bytes up to the cap itself. Sources over their
// share can then hold at most seven eighths of the cap between them, which
// leaves the rest to the others.

// kindPendingBytes counts the bytes held for what is not yet authorized.
const kindPendingBytes limitKind = "pending bytes"

// pendingBytesTightNum/Den is the share of TotalLimits.MaxPendingBytes in use
// from which the broker economises: a new HTTPS carrier session from a source
// over its fair share gets small buffers, and a source holding bytes, but no
// more than its fair share, is not scored for handshakes cut off part-way.
const pendingBytesTightNum, pendingBytesTightDen = 1, 2

// pendingBytesFairFloor is the least fair share: a source holding no more
// than this is never over its share.
const pendingBytesFairFloor = 1 << 20

// pendingBytesSoftLimit is where fair share starts to apply, for a cap of c:
// seven eighths of it.
func pendingBytesSoftLimit(c int64) int64 { return c - c/8 }

// byteCapPenalty scores a pipe refused a buffer because its source held its
// whole MaxPendingBytes, when the pipe itself held bytes. A pipe from a
// legitimate inside broker holds a small fraction of the per-source cap, so a
// source reaches it only by holding many pipes that each hold a lot.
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

	// conn is the TCP connection the account is for (receiveBudget), so a
	// refusal for capacity can be found from it; nil for a pipe's account.
	conn net.Conn
	// capacity is set once the account was refused bytes for capacity (a
	// busy refusal): what was cut off then is not its source's doing.
	capacity atomic.Bool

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
// they would take the source past its cap, the class or the broker past
// theirs, or, near a class's or the broker's cap, a source not vouched for
// past its fair share. A refusal at the source's own cap scores the source,
// once per account and only if the account itself holds bytes, and is not
// Busy: the source itself holds the bytes. The others are Busy. A closed
// account counts nothing and refuses nothing.
func (a *byteAccount) Reserve(n int) error {
	if a == nil || n <= 0 {
		return nil
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	err, fair := a.l.reserveBytes(a.keys, int64(n), false)
	if fair && a.l.rep.vouchedFor(a.ep) {
		err, _ = a.l.reserveBytes(a.keys, int64(n), true)
	}
	score := false
	if err == nil {
		a.held += int64(n)
	} else if err.Scope == scopeSource.String() && a.held > 0 && !a.scored {
		a.scored, score = true, true
	}
	a.mu.Unlock()
	if err == nil {
		return nil
	}
	if err.AtCap {
		a.capacity.Store(true)
		if a.conn != nil {
			a.l.capacityClosed.Store(a.conn, time.Now())
		}
	}
	a.l.refusals.note(err)
	if score {
		p := byteCapPenalty
		p.detail = a.detail
		a.l.rep.score(a.ep, p)
	}
	return err
}

// Release counts n fewer bytes held. Releasing more than the account holds
// is a bug in whatever reserved them: the account goes to zero and the
// limiter counts the mismatch, which its sweep logs. Releases after the
// account closed count nothing.
func (a *byteAccount) Release(n int) {
	if a == nil || n <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	m := int64(n)
	if m > a.held {
		a.l.overReleases.Add(1)
		m = a.held
	}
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

// sourceKeyOf is the source counter in keys, if there is one.
func sourceKeyOf(keys []countKey) (countKey, bool) {
	if len(keys) > 0 && keys[0].scope == scopeSource {
		return keys[0], true
	}
	return countKey{}, false
}

// fairShareLocked is a source's fair share of the cap c on the counter k,
// for a source holding srcHeld. The caller holds l.mu.
func (l *limiter) fairShareLocked(k countKey, c, srcHeld int64) int64 {
	holders := l.holdersTotal
	if k.scope == scopeClass {
		holders = l.holders[k.class]
	}
	if srcHeld == 0 {
		holders++ // the source itself, about to hold some
	}
	return max(c/int64(holders+1), pendingBytesFairFloor)
}

// reserveBytes adds n to every counter in keys, or to none and returns why.
// fair reports a refusal only for the source's fair share, which a vouched
// source is exempt from; vouched skips that check.
func (l *limiter) reserveBytes(keys []countKey, n int64, vouched bool) (refusal *LimitError, fair bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	src, hasSrc := sourceKeyOf(keys)
	srcHeld := l.bytes[src]
	refuse := func(k countKey, limit int64, busy bool) *LimitError {
		return &LimitError{
			What:   string(kindPendingBytes),
			Scope:  k.scope.String(),
			Class:  k.class,
			Source: k.source,
			Limit:  byteText(float64(limit)) + " at once",
			AtCap:  busy,
		}
	}
	for _, k := range keys {
		c := byteCap(l.pol, k)
		if c <= 0 {
			continue
		}
		if l.bytes[k]+n > c {
			return refuse(k, c, k.scope != scopeSource), false
		}
		if k.scope == scopeSource || !hasSrc || vouched {
			continue
		}
		if l.bytes[k]+n > pendingBytesSoftLimit(c) && srcHeld+n > l.fairShareLocked(k, c, srcHeld) {
			e := refuse(k, c, true)
			e.Source = src.source
			e.Limit = "fair share of " + e.Limit
			return e, true
		}
	}
	if hasSrc && srcHeld == 0 {
		l.holdersTotal++
		l.holders[src.class]++
	}
	for _, k := range keys {
		l.bytes[k] += n
	}
	l.publishPendingBytesLocked()
	return nil, false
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
			continue
		}
		delete(l.bytes, k)
		if k.scope == scopeSource {
			l.holdersTotal--
			if h := l.holders[k.class] - 1; h > 0 {
				l.holders[k.class] = h
			} else {
				delete(l.holders, k.class)
			}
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

// shareOfTotal is, while the broker-wide budget is tight, how much the
// source of ep holds and its fair share of the broker-wide cap; ok is false
// when the budget is not tight or ep has no source.
func (l *limiter) shareOfTotal(ep endpoint) (held, share int64, ok bool) {
	if ep.exempt || ep.noSource || !ep.addr.IsValid() {
		return 0, 0, false
	}
	keys := l.pendingBytesKeys(ep)
	src, _ := sourceKeyOf(keys)
	total := countKey{kind: kindPendingBytes, scope: scopeTotal}
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.pol.limits.Total.MaxPendingBytes
	if c <= 0 || l.bytes[total]*pendingBytesTightDen < c*pendingBytesTightNum {
		return 0, 0, false
	}
	held = l.bytes[src]
	return held, l.fairShareLocked(total, c, held), true
}

// pendingBytesExcused reports whether a handshake from ep cut off part-way is
// excused by memory pressure: the broker-wide budget is tight, and the source
// holds bytes, but no more than its fair share. A source holding nothing was
// not cut off for the bytes it held, and one over its share is the pressure.
func (l *limiter) pendingBytesExcused(ep endpoint) bool {
	held, share, ok := l.shareOfTotal(ep)
	return ok && held > 0 && held <= share
}

// pendingBytesConstrain reports whether a new HTTPS carrier session from
// remote starts with small buffers: the broker-wide budget is tight and the
// source holds more than its fair share.
func (l *limiter) pendingBytesConstrain(remote string) bool {
	held, share, ok := l.shareOfTotal(l.endpointForString(remote))
	return ok && held > share
}

// pendingBytesRefusal refuses a new connection or pipe from ep while its
// source holds its whole byte cap, or, from seven eighths of its class's or
// the broker's cap, while the source holds more than its fair share and is
// not vouched for. A source holding nothing is admitted even at a full cap:
// its bytes are refused only as it tries to hold them, and other sources'
// pipes not yet authorized free theirs within the probation. It is a
// refusal for capacity: it never scores. A stream over a carrier pipe is not
// refused: its pipe was.
func (l *limiter) pendingBytesRefusal(ep endpoint) *LimitError {
	if ep.exempt || ep.noSource {
		return nil
	}
	keys := l.pendingBytesKeys(ep)
	src, hasSrc := sourceKeyOf(keys)
	vouched := l.rep.vouchedFor(ep)
	l.mu.Lock()
	defer l.mu.Unlock()
	srcHeld := l.bytes[src]
	for _, k := range keys {
		c := byteCap(l.pol, k)
		if c <= 0 {
			continue
		}
		limit := byteText(float64(c)) + " at once"
		switch {
		case k.scope == scopeSource:
			if l.bytes[k] < c {
				continue
			}
		case hasSrc && !vouched && l.bytes[k] >= pendingBytesSoftLimit(c) && srcHeld > l.fairShareLocked(k, c, srcHeld):
			limit = "fair share of " + limit
		default:
			continue
		}
		e := &LimitError{
			What:   string(kindPendingBytes),
			Scope:  k.scope.String(),
			Class:  k.class,
			Source: src.source,
			Limit:  limit,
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
// buffers stop counting when the pipe is authorized; a fresh account for a
// TCP connection; nil for an exempt connection and for a stream over any
// other carrier pipe.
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
	if _, ok := carrier.PipeOf(conn); ok {
		return nil
	}
	a := l.newByteAccount(l.endpointOf(conn), "")
	if a == nil {
		return nil
	}
	a.conn = conn
	return a
}

// closedForCapacity reports whether conn -- a TCP connection, or a stream
// over a carrier pipe -- had bytes refused for capacity, which closed it or
// its pipe.
func (l *limiter) closedForCapacity(conn net.Conn) bool {
	if t := pipeTicketOf(conn); t != nil {
		return t.acct != nil && t.acct.capacity.Load()
	}
	_, ok := l.capacityClosed.Load(conn)
	return ok
}

// capacityClosedMemory is how long a TCP connection refused bytes for
// capacity is remembered, for the audit events about its end.
const capacityClosedMemory = time.Minute

// sweepCapacityClosed forgets the connections refused for capacity long
// enough ago.
func (l *limiter) sweepCapacityClosed(now time.Time) {
	l.capacityClosed.Range(func(k, v any) bool {
		if t, _ := v.(time.Time); now.Sub(t) >= capacityClosedMemory {
			l.capacityClosed.Delete(k)
		}
		return true
	})
}

// noteOverReleases logs the releases of more bytes than an account held
// since the last call. Each is a bug in what reserved them.
func (l *limiter) noteOverReleases() {
	if n := l.overReleases.Swap(0); n > 0 && l.log != nil {
		l.log.Warn("pending-bytes accounting released more than an account held; please report this",
			"releases", n)
	}
}
