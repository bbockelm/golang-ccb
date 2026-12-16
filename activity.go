package ccbserver

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// activity keeps what each address has been doing lately, for Server.Activity
// and `htc-ccb top`: how many daemons it has registered and relays running,
// and its registrations, drops, requests, refusals and relayed bytes over the
// last minute. Every method is safe on a nil *activity and does nothing.
//
// An address is what the per-source limits count it as: the address masked to
// its class's source prefix (a /64 for IPv6 by default).
type activity struct {
	now   func() time.Time
	start time.Time
	pol   atomic.Pointer[policy] // the policy in force; read without its lock

	mu      sync.Mutex
	sources map[netip.Prefix]*activitySource
	max     int
	// total is the whole broker; untracked the addresses beyond max.
	total     activitySource
	untracked activitySource
	relays    map[*activityRelay]struct{}
}

const (
	// activityQuantum is one slot of a source's recent counts, and
	// activitySlots how many are kept: the current one and a minute of full
	// ones.
	activityQuantum = 5 * time.Second
	activitySlots   = 13
	// activityRateSlots is how many full slots a data rate averages over.
	activityRateSlots = 2
	// activitySample is how often the bytes of running relays are added to
	// their addresses.
	activitySample = time.Second
	// maxActivitySources bounds the addresses remembered, at about 700 bytes
	// each.
	maxActivitySources = 16384
	// activityIdle is how long an address with nothing open is remembered.
	activityIdle = time.Hour
	// maxActivityReasons bounds the different reasons kept for one address.
	maxActivityReasons = 8
)

// otherReason counts the reasons beyond maxActivityReasons.
const otherReason = "other"

// activityCounts is what is counted in each slot.
type activityCounts struct {
	registrations uint32
	drops         uint32
	requests      uint32
	refusals      uint32
	up, down      int64 // bytes the address sent, and was sent, over relays
}

func (c *activityCounts) addAll(o activityCounts) {
	c.registrations += o.registrations
	c.drops += o.drops
	c.requests += o.requests
	c.refusals += o.refusals
	c.up += o.up
	c.down += o.down
}

// reasonCount is how often one reason was given.
type reasonCount struct {
	reason string
	n      int64
}

// activitySource is one address. A source with anything open (live or
// relaying not 0) is never forgotten, so whoever opened it may keep the
// pointer until it closes.
type activitySource struct {
	key      netip.Prefix // zero for a peer with no address, the total and the untracked
	live     int          // daemons registered now
	relaying int          // relay ends open now
	// registered is whether a daemon ever registered from here: such an
	// address is forgotten after those that only ever connected.
	registered bool
	lastSeen   time.Time

	slot  int64 // quanta since the start that the head slot stands for
	ring  [activitySlots]activityCounts
	drops []reasonCount
	refus []reasonCount
}

// activityRelay is a running relay, whose bytes are added to its two ends as
// it runs.
type activityRelay struct {
	requester, target *activitySource
	// outbound is a CCB_PROXY_CONNECT: the daemon is the requester, not the
	// target, which decides which way is up for the whole broker.
	outbound bool
	bytes    *relayBytes
	// Counted so far.
	toRequester, toTarget int64
}

// relayBytes counts a relay's bytes as they are written to each side.
type relayBytes struct{ toRequester, toTarget atomic.Int64 }

func newActivity(p *policy, now func() time.Time) *activity {
	if now == nil {
		now = time.Now
	}
	a := &activity{
		now:     now,
		start:   now(),
		sources: map[netip.Prefix]*activitySource{},
		max:     maxActivitySources,
		relays:  map[*activityRelay]struct{}{},
	}
	a.pol.Store(p)
	return a
}

func (a *activity) setPolicy(p *policy) {
	if a != nil {
		a.pol.Store(p)
	}
}

// slotAt is the quantum now falls in.
func (a *activity) slotAt(now time.Time) int64 { return int64(now.Sub(a.start) / activityQuantum) }

// head returns the counts of the slot cur, clearing the slots passed since
// the source was last touched.
func (s *activitySource) head(cur int64) *activityCounts {
	if steps := cur - s.slot; steps >= activitySlots {
		clear(s.ring[:])
		s.slot = cur
	} else if steps > 0 {
		for i := s.slot + 1; i <= cur; i++ {
			s.ring[i%activitySlots] = activityCounts{}
		}
		s.slot = cur
	}
	return &s.ring[s.slot%activitySlots]
}

// keyOf is the address ep's source is kept under, zero for a peer with none.
func (a *activity) keyOf(addr netip.Addr) netip.Prefix {
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	v4, v6 := a.pol.Load().classify(addr).lim.prefixBits()
	bits := v6
	if addr.Is4() {
		bits = v4
	}
	return netip.PrefixFrom(addr, bits).Masked()
}

// sourceLocked finds or starts key's entry. With the table full it makes
// room by forgetting an address with nothing open, and counts key with the
// untracked when it finds none.
func (a *activity) sourceLocked(key netip.Prefix, now time.Time) *activitySource {
	s := a.sources[key]
	if s == nil {
		if len(a.sources) >= a.max && !a.evictLocked() {
			return &a.untracked
		}
		s = &activitySource{key: key, slot: a.slotAt(now)}
		a.sources[key] = s
	}
	s.lastSeen = now
	return s
}

// evictLocked forgets one address with nothing open, out of a sample of the
// table: one no daemon ever registered from if there is one, else the one
// idle longest. A flood of addresses that only connect so pushes out its own.
func (a *activity) evictLocked() bool {
	var victim *activitySource
	n := 0
	for _, s := range a.sources {
		if n++; n > evictSample {
			break
		}
		if s.live > 0 || s.relaying > 0 {
			continue
		}
		if victim == nil || (victim.registered && !s.registered) ||
			(victim.registered == s.registered && s.lastSeen.Before(victim.lastSeen)) {
			victim = s
		}
	}
	if victim == nil {
		return false
	}
	delete(a.sources, victim.key)
	return true
}

// count runs f on the current slot of addr's entry and of the total.
func (a *activity) count(addr netip.Addr, f func(*activityCounts)) {
	if a == nil {
		return
	}
	key := a.keyOf(addr)
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.slotAt(now)
	f(a.sourceLocked(key, now).head(cur))
	f(a.total.head(cur))
}

// request counts a request made by ep.
func (a *activity) request(ep endpoint) {
	a.count(ep.addr, func(c *activityCounts) { c.requests++ })
}

// registered counts a daemon at ep registering. The returned function counts
// its connection ending, and why.
func (a *activity) registered(ep endpoint) (dropped func(reason string)) {
	if a == nil {
		return func(string) {}
	}
	key := a.keyOf(ep.addr)
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.slotAt(now)
	s := a.sourceLocked(key, now)
	for _, e := range []*activitySource{s, &a.total} {
		e.live++
		e.registered = true
		e.head(cur).registrations++
	}
	return func(reason string) {
		now := a.now()
		a.mu.Lock()
		defer a.mu.Unlock()
		cur := a.slotAt(now)
		s.lastSeen = now
		for _, e := range []*activitySource{s, &a.total} {
			e.live--
			e.head(cur).drops++
			e.drops = addReason(e.drops, reason)
		}
	}
}

// refused counts a refusal against the source it names.
func (a *activity) refused(e *LimitError) {
	if a == nil {
		return
	}
	reason := e.What + ", " + e.Scope
	if e.Scope == scopeLockedOut {
		reason = scopeLockedOut
	}
	var key netip.Prefix
	untracked := false
	if p, err := netip.ParsePrefix(e.Source); err == nil {
		key = p
	} else if addr, err := netip.ParseAddr(e.Source); err == nil {
		key = a.keyOf(addr)
	} else {
		untracked = e.Source == overflowSource
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.slotAt(now)
	s := &a.untracked
	if !untracked {
		s = a.sourceLocked(key, now)
	}
	for _, e := range []*activitySource{s, &a.total} {
		e.head(cur).refusals++
		e.refus = addReason(e.refus, reason)
	}
}

func addReason(rs []reasonCount, reason string) []reasonCount {
	for i := range rs {
		if rs[i].reason == reason {
			rs[i].n++
			return rs
		}
	}
	if len(rs) >= maxActivityReasons && reason != otherReason {
		return addReason(rs, otherReason)
	}
	return append(rs, reasonCount{reason, 1})
}

// relayStarted follows a relay between requester and target, whose bytes are
// counted in n. The returned function ends it.
func (a *activity) relayStarted(requester, target endpoint, outbound bool, n *relayBytes) (ended func()) {
	if a == nil {
		return func() {}
	}
	rk, tk := a.keyOf(requester.addr), a.keyOf(target.addr)
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	r := &activityRelay{outbound: outbound, bytes: n}
	// Each end is marked open before the next is found, which may have to
	// make room.
	r.requester = a.sourceLocked(rk, now)
	r.requester.relaying++
	r.target = a.sourceLocked(tk, now)
	if r.target != r.requester {
		r.target.relaying++
	}
	a.total.relaying++
	a.relays[r] = struct{}{}
	return func() {
		now := a.now()
		a.mu.Lock()
		defer a.mu.Unlock()
		a.sampleLocked(r, a.slotAt(now))
		r.requester.relaying--
		r.requester.lastSeen = now
		if r.target != r.requester {
			r.target.relaying--
			r.target.lastSeen = now
		}
		a.total.relaying--
		delete(a.relays, r)
	}
}

// sampleLocked adds what r has moved since it was last sampled.
func (a *activity) sampleLocked(r *activityRelay, cur int64) {
	toRequester, toTarget := r.bytes.toRequester.Load(), r.bytes.toTarget.Load()
	dr, dt := toRequester-r.toRequester, toTarget-r.toTarget
	if dr == 0 && dt == 0 {
		return
	}
	r.toRequester, r.toTarget = toRequester, toTarget
	req, tgt, tot := r.requester.head(cur), r.target.head(cur), a.total.head(cur)
	req.up += dt
	req.down += dr
	tgt.up += dr
	tgt.down += dt
	if r.outbound {
		tot.up += dt
		tot.down += dr
	} else {
		tot.up += dr
		tot.down += dt
	}
}

// run samples the running relays, and forgets idle addresses, until ctx ends.
func (a *activity) run(ctx context.Context) {
	if a == nil {
		return
	}
	t := time.NewTicker(activitySample)
	defer t.Stop()
	swept := a.now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := a.now()
		a.mu.Lock()
		a.sampleAllLocked(now)
		if now.Sub(swept) >= time.Minute {
			swept = now
			for k, s := range a.sources {
				if s.live == 0 && s.relaying == 0 && now.Sub(s.lastSeen) >= activityIdle {
					delete(a.sources, k)
				}
			}
		}
		a.mu.Unlock()
	}
}

func (a *activity) sampleAllLocked(now time.Time) {
	cur := a.slotAt(now)
	for r := range a.relays {
		a.sampleLocked(r, cur)
	}
}

// activityUse is one source's standing at a moment.
type activityUse struct {
	key            netip.Prefix
	live, relaying int
	minute         activityCounts // over the last minute; its bytes are not used
	up, down       float64        // bytes per second
	drops, refus   []reasonCount
}

// useLocked reads s as of slot cur. elapsed is how long the broker has been
// counting, which a rate just after the start averages over.
func (s *activitySource) useLocked(cur int64, elapsed time.Duration) activityUse {
	s.head(cur)
	u := activityUse{key: s.key, live: s.live, relaying: s.relaying,
		drops: append([]reasonCount(nil), s.drops...), refus: append([]reasonCount(nil), s.refus...)}
	for _, c := range s.ring {
		u.minute.addAll(c)
	}
	var moved activityCounts
	over := activityRateSlots * activityQuantum
	if cur < activityRateSlots {
		// Not that many full slots yet: everything so far.
		moved, over = u.minute, max(elapsed, time.Second)
	} else {
		for i := cur - activityRateSlots; i < cur; i++ {
			moved.addAll(s.ring[i%activitySlots])
		}
	}
	u.up = float64(moved.up) / over.Seconds()
	u.down = float64(moved.down) / over.Seconds()
	return u
}

// activitySnapshot is every source at a moment.
type activitySnapshot struct {
	total, untracked activityUse
	sources          []activityUse
}

func (a *activity) snapshot() activitySnapshot {
	var out activitySnapshot
	if a == nil {
		return out
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sampleAllLocked(now)
	cur, elapsed := a.slotAt(now), now.Sub(a.start)
	out.total = a.total.useLocked(cur, elapsed)
	out.untracked = a.untracked.useLocked(cur, elapsed)
	out.sources = make([]activityUse, 0, len(a.sources))
	for _, s := range a.sources {
		out.sources = append(out.sources, s.useLocked(cur, elapsed))
	}
	return out
}

// prefixText is how the limits and the log name a source: an address, or a
// prefix wider than one.
func prefixText(p netip.Prefix) string {
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

// topReason is the most common reason, for a one-line summary.
func topReason(rs []reasonCount) string {
	best := -1
	for i, r := range rs {
		if best < 0 || r.n > rs[best].n || (r.n == rs[best].n && strings.Compare(r.reason, rs[best].reason) < 0) {
			best = i
		}
	}
	if best < 0 {
		return ""
	}
	return rs[best].reason
}
