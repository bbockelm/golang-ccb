package ccbserver

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-ccb/asn"
)

// track is one kind of bad behaviour, scored and locked out separately: a
// scanner deserves a day and a misconfigured site a minute, and one score
// cannot give both.
type track int

const (
	trackProbe track = iota
	trackAuth
	numTracks
)

func (t track) String() string {
	if t == trackProbe {
		return "probe"
	}
	return "auth"
}

func (t track) settings(c *ClassLimits) Lockout {
	if t == trackProbe {
		return c.ProbeLockout
	}
	return c.AuthLockout
}

// penalty is one scored event, as penaltyFor or a handler describes it.
type penalty struct {
	track  track
	reason string // stable: a cedar audit reason, or one of the probe reasons
	weight int
	// empty takes the weight from the class's EmptyConnectionWeight.
	empty bool
	// detail is the authentication method or the opening bytes' fingerprint,
	// for the lockout's log line and journal record.
	detail string
	// saturable events are not counted while the broker is saturated: a
	// handshake cut off part-way is likelier the broker's slowness then.
	saturable bool
}

// trackState is one source's standing on one track.
type trackState struct {
	level   float64   // the penalty bucket, drained to at
	at      time.Time // when level was last drained
	reasons map[string]int
	details map[string]int
	strikes int       // lockouts so far, for escalation
	lastEnd time.Time // when the last lockout ended, or will
}

// drain empties the bucket by the time since it was last drained. A bucket
// that reaches empty forgets what filled it.
func (ts *trackState) drain(now time.Time, decay time.Duration) {
	if !ts.at.IsZero() && decay > 0 {
		ts.level = math.Max(0, ts.level-float64(now.Sub(ts.at))/float64(decay))
	}
	ts.at = now
	if ts.level == 0 {
		ts.reasons, ts.details = nil, nil
	}
}

// srcState is everything kept about one source.
type srcState struct {
	addr   netip.Addr // an address in the source, to classify it by
	tracks [numTracks]trackState
	// liveRegs counts the registrations the source holds; lastVouch is when
	// one last ended or the source last ran a command as a real identity.
	liveRegs  int
	lastVouch time.Time
	// lastReal is when the source last ran a command as a real identity
	// (vouches), which a registration alone does not show: its identity is
	// whatever the pool's policy accepts, CLAIMTOBE included.
	lastReal   time.Time
	vouchNoted time.Time // the last "would lock out, vouched" record
}

// srcKey names a source within its class. The class is part of the key, as
// it is in the rate limits' buckets: two classes can mask addresses to the
// same prefix, and each judges its own sources by its own settings.
type srcKey struct {
	class  string
	source string
}

type banKey struct {
	track track
	src   srcKey
}

// ban is a lockout in force (or, observed, one that would be).
type ban struct {
	key      banKey
	addr     netip.Addr // the address that earned it
	start    time.Time
	until    time.Time
	strike   int
	observed bool
	refused  int
	// asns are the origin ASNs of addr when the lockout started, for its
	// log lines and records; a reload of the prefix-to-AS table does not
	// change them.
	asns []uint32
	// tier is the tier addr's block was in when the lockout started, and
	// asnShrink the level the lockout shrank its ASN budget to, 0 for none
	// (tiers.go).
	tier      string
	asnShrink int
}

// Journal record types for lockouts.
const (
	recordLockoutStart   = "app.ccb.lockout.start"
	recordLockoutEnd     = "app.ccb.lockout.end"
	recordLockoutLifted  = "app.ccb.lockout.lifted"
	recordLockoutVouched = "app.ccb.lockout.vouched"
)

// vouchNoteEvery bounds the "would lock out, vouched" log line and record to
// one per source per period.
const vouchNoteEvery = time.Hour

// evictSample is how many entries a full table looks at to find one to drop.
// Go's map iteration starts at a random place, so this is a random sample,
// and the lowest score in it is close to the lowest overall without scanning
// a table of a hundred thousand sources under the lock.
const evictSample = 16

// reputation scores sources by what they do wrong and locks out those that
// keep doing it. It is owned by the limiter and shares its policy, classes
// and source keys, so a site described once gets both.
type reputation struct {
	log      *slog.Logger
	refusals *refusalLog
	stats    *brokerStats // lockouts started and connections refused

	mu      sync.Mutex
	pol     *policy
	journal audit.AppRecorder
	// saturated reports the broker crowded for ep: a handshake from it cut
	// off part-way is likelier the broker's doing.
	saturated   func(ep endpoint) bool
	sources     map[srcKey]*srcState
	bans        map[banKey]*ban
	pendingHits map[srcKey]time.Time // when a source last hit its pending cap
	// classHits is when each class last hit its class-wide pending cap.
	classHits map[string]time.Time

	// lockedOut, if set, is told of each lockout as it starts, under the
	// lock: see limiter.lockedOut.
	lockedOut func(p *policy, a netip.Addr, source string, observed bool) (tier string, shrink int, fx func())
	// orgs names the holders of ASNs in log lines; nil when there is no
	// AS organizations table.
	orgs atomic.Pointer[ASNOrgTable]

	// Since the last sweep, for its summary.
	untracked   int
	unenforced  int
	classScores map[string]*[numTracks]int
}

func newReputation(p *policy, log *slog.Logger, refusals *refusalLog) *reputation {
	return &reputation{
		log:         log,
		refusals:    refusals,
		pol:         p,
		sources:     map[srcKey]*srcState{},
		bans:        map[banKey]*ban{},
		pendingHits: map[srcKey]time.Time{},
		classHits:   map[string]time.Time{},
		classScores: map[string]*[numTracks]int{},
	}
}

// setJournal sets where lockout records go. A nil one records nothing.
func (r *reputation) setJournal(j audit.AppRecorder) {
	r.mu.Lock()
	r.journal = j
	r.mu.Unlock()
}

// setSaturated sets how the broker reports itself crowded for a source.
func (r *reputation) setSaturated(f func(ep endpoint) bool) {
	r.mu.Lock()
	r.saturated = f
	r.mu.Unlock()
}

func (r *reputation) mode() BanMode {
	if m := r.pol.limits.BanMode; m != "" {
		return m
	}
	return BanOff
}

func (r *reputation) maxTracked() int {
	if n := r.pol.limits.MaxTrackedSources; n > 0 {
		return n
	}
	return DefaultMaxTrackedSources
}

func (r *reputation) maxBanned() int {
	if n := r.pol.limits.MaxBannedSources; n > 0 {
		return n
	}
	return DefaultMaxBannedSources
}

func (r *reputation) banMemory() time.Duration {
	if d := r.pol.limits.BanMemory; d > 0 {
		return d
	}
	return DefaultBanMemory
}

// effects are what a decision made under the lock has to tell the log and
// the journal, done after it is released so neither waits on the other.
type effects []func()

func (e effects) run() {
	for _, f := range e {
		f()
	}
}

// entry returns a source's state, creating it if there is room. scoring
// entries respect MaxTrackedSources; vouching ones do not, because only an
// authenticated identity or a registration creates them, and those are
// bounded elsewhere.
func (r *reputation) entry(key srcKey, addr netip.Addr, scoring bool) *srcState {
	if st, ok := r.sources[key]; ok {
		return st
	}
	if scoring && len(r.sources) >= r.maxTracked() && !r.evictOne() {
		return nil
	}
	st := &srcState{addr: addr}
	r.sources[key] = st
	return st
}

// evictOne drops a low-scored entry from a sample of the table. It never
// drops a source that is locked out, registered, vouched for, or still
// remembered for an earlier lockout: that would lift a lockout, take a good
// source's immunity, or reset a scanner's escalation, on a flood of new
// addresses.
func (r *reputation) evictOne() bool {
	now := time.Now()
	var victim srcKey
	found := false
	best := math.Inf(1)
	n := 0
	for key, st := range r.sources {
		if n++; n > evictSample {
			break
		}
		if !r.evictable(key, st, now) {
			continue
		}
		if s := r.levelOf(st, now); s < best {
			victim, best, found = key, s, true
		}
	}
	if !found {
		return false
	}
	delete(r.sources, victim)
	return true
}

func (r *reputation) evictable(key srcKey, st *srcState, now time.Time) bool {
	if st.liveRegs > 0 || r.vouchedLocked(st, now) {
		return false
	}
	mem := r.banMemory()
	for t := range numTracks {
		if _, ok := r.bans[banKey{t, key}]; ok {
			return false
		}
		if ts := &st.tracks[t]; ts.strikes > 0 && now.Sub(ts.lastEnd) <= mem {
			return false
		}
	}
	return true
}

// levelOf is a source's highest current score, as a fraction of its burst.
func (r *reputation) levelOf(st *srcState, now time.Time) float64 {
	var hi float64
	c := r.pol.classify(st.addr)
	for t := range numTracks {
		ts := &st.tracks[t]
		lk := t.settings(&c.lim)
		if ts.level == 0 || !lk.Enabled {
			continue
		}
		lvl := math.Max(0, ts.level-float64(now.Sub(ts.at))/float64(lk.PenaltyDecay))
		hi = math.Max(hi, lvl/float64(lk.PenaltyBurst))
	}
	return hi
}

// brokerCrowded reports whether the broker, rather than the peer at ep, may
// be why ep's handshakes are slow: the broker's own pending connections are
// high, or the source was at its pending cap within the minute -- the test
// a saturable penalty uses.
func (r *reputation) brokerCrowded(ep endpoint) bool {
	if r.saturated != nil && r.saturated(ep) {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, key, ok := r.source(ep)
	if !ok {
		return false
	}
	t, hit := r.pendingHits[key]
	return hit && time.Since(t) < time.Minute
}

// realVouched reports whether ep's source ran a command as a real identity
// (not CLAIMTOBE, anonymous or unmapped; see vouches) within its class's
// VouchTime.
func (r *reputation) realVouched(ep endpoint) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, key, ok := r.source(ep)
	if !ok {
		return false
	}
	st := r.sources[key]
	if st == nil || st.lastReal.IsZero() {
		return false
	}
	vt := r.pol.classify(st.addr).lim.VouchTime
	return vt > 0 && time.Since(st.lastReal) <= vt
}

// vouchedLocked reports whether a source is immune to lockout: it holds a
// registration, or held one or ran a command as a real identity within its
// class's VouchTime.
func (r *reputation) vouchedLocked(st *srcState, now time.Time) bool {
	if st.liveRegs == 0 && st.lastVouch.IsZero() {
		return false
	}
	vt := r.pol.classify(st.addr).lim.VouchTime
	if vt <= 0 {
		return false
	}
	if st.liveRegs > 0 {
		return true
	}
	return now.Sub(st.lastVouch) <= vt
}

// source resolves an endpoint to its class and source key. ok is false for
// an endpoint that is not scored per source.
func (r *reputation) source(ep endpoint) (c *compiledClass, key srcKey, ok bool) {
	if ep.exempt || ep.noSource || !ep.addr.IsValid() {
		return nil, srcKey{}, false
	}
	c = r.pol.classify(ep.addr)
	return c, keyIn(c, ep.addr), true
}

func keyIn(c *compiledClass, a netip.Addr) srcKey {
	return srcKey{class: c.name, source: sourceKey(c, a)}
}

// score adds p against ep.
func (r *reputation) score(ep endpoint, p penalty) {
	r.mu.Lock()
	fx := r.scoreLocked(ep, p, time.Now())
	r.mu.Unlock()
	fx.run()
}

func (r *reputation) scoreLocked(ep endpoint, p penalty, now time.Time) effects {
	if r.mode() == BanOff || ep.exempt {
		return nil
	}
	c := r.pol.classify(ep.addr)
	lk := p.track.settings(&c.lim)
	if !lk.Enabled {
		return nil
	}
	weight := p.weight
	if p.empty {
		weight = c.lim.EmptyConnectionWeight
	}
	if weight <= 0 {
		return nil
	}
	if p.saturable && r.saturated != nil && r.saturated(ep) {
		return nil
	}
	// Carriers and address-less peers count toward their class's total, for
	// alerting, and are never locked out: one carrier fronts a cluster.
	cs := r.classScores[c.name]
	if cs == nil {
		cs = &[numTracks]int{}
		r.classScores[c.name] = cs
	}
	_, key, ok := r.source(ep)
	if !ok {
		cs[p.track] += weight
		return nil
	}
	bk := banKey{p.track, key}
	if b, live := r.bans[bk]; live && now.Before(b.until) {
		// Only an observed lockout lets the source through to be scored, and
		// an enforced one would have refused it: neither extends the lockout.
		return nil
	}
	if p.saturable && r.crowdedLocked(key, now) {
		return nil
	}
	cs[p.track] += weight
	st := r.entry(key, ep.addr, true)
	if st == nil {
		r.untracked++
		return nil
	}
	ts := &st.tracks[p.track]
	ts.drain(now, lk.PenaltyDecay)
	ts.level += float64(weight)
	if ts.reasons == nil {
		ts.reasons = map[string]int{}
	}
	ts.reasons[p.reason]++
	if p.detail != "" {
		if ts.details == nil {
			ts.details = map[string]int{}
		}
		ts.details[p.detail]++
	}
	if ts.level < float64(lk.PenaltyBurst) {
		return nil
	}
	reasons, details := ts.reasons, ts.details
	ts.level, ts.reasons, ts.details = 0, nil, nil

	if r.vouchedLocked(st, now) {
		if !st.vouchNoted.IsZero() && now.Sub(st.vouchNoted) < vouchNoteEvery {
			return nil
		}
		st.vouchNoted = now
		return effects{r.vouchedEffect(bk, ep.addr, st.liveRegs, st.lastVouch, reasons, details, now)}
	}

	if !ts.lastEnd.IsZero() && now.Sub(ts.lastEnd) > r.banMemory() {
		ts.strikes = 0
	}
	if len(r.bans) >= r.maxBanned() {
		if _, replacing := r.bans[bk]; !replacing {
			r.unenforced++
			return nil
		}
	}
	ts.strikes++
	d := banDuration(lk, ts.strikes)
	b := &ban{
		key:      bk,
		addr:     ep.addr,
		start:    now,
		until:    now.Add(d),
		strike:   ts.strikes,
		observed: r.mode() != BanEnforce,
		asns:     slices.Clone(r.pol.origins(ep.addr)),
	}
	var fx effects
	demoted := r.noteLockedOut(b, key.source)
	if old, ok := r.bans[bk]; ok {
		// An expired lockout not yet swept: end it before the new one starts,
		// so its record is not lost.
		fx = append(fx, r.endEffect(old))
	}
	r.bans[bk] = b
	ts.lastEnd = b.until
	if b.observed {
		r.stats.inc(statLockoutsObserved)
	} else {
		r.stats.inc(statLockouts)
	}
	fx = append(fx, r.startEffect(b, reasons, details))
	if demoted != nil {
		fx = append(fx, demoted)
	}
	return fx
}

// noteLockedOut tells the lockedOut hook of b starting, and fills in the
// tier and ASN budget it reports. It returns the demotion's log line and
// record, if any.
func (r *reputation) noteLockedOut(b *ban, source string) func() {
	if r.lockedOut == nil {
		return nil
	}
	var demoted func()
	b.tier, b.asnShrink, demoted = r.lockedOut(r.pol, b.addr, source, b.observed)
	return demoted
}

// crowdedLocked reports whether key's source, or its class, hit its pending
// cap within the last minute.
func (r *reputation) crowdedLocked(key srcKey, now time.Time) bool {
	if t, hit := r.pendingHits[key]; hit && now.Sub(t) < time.Minute {
		return true
	}
	t, hit := r.classHits[key.class]
	return hit && now.Sub(t) < time.Minute
}

// banDuration is the strike'th lockout's length: BanTime doubled for every
// earlier strike, up to MaxBanTime.
func banDuration(lk Lockout, strike int) time.Duration {
	d := lk.BanTime
	for i := 1; i < strike && d < lk.MaxBanTime; i++ {
		if d > lk.MaxBanTime/2 {
			return lk.MaxBanTime
		}
		d *= 2
	}
	return min(d, lk.MaxBanTime)
}

// admit refuses a connection from a locked-out source. It runs first in
// admitConn, before the pending cap and the connect token, so a locked-out
// source costs neither.
func (r *reputation) admit(ep endpoint) error {
	r.mu.Lock()
	fx, err := r.admitLocked(ep, time.Now())
	r.mu.Unlock()
	fx.run()
	if err != nil {
		r.refusals.note(err)
		return err
	}
	return nil
}

func (r *reputation) admitLocked(ep endpoint, now time.Time) (effects, *LimitError) {
	if len(r.bans) == 0 {
		return nil, nil
	}
	c, key, ok := r.source(ep)
	if !ok {
		return nil, nil
	}
	var fx effects
	var refuse *ban
	observed := false
	for t := range numTracks {
		bk := banKey{t, key}
		b := r.bans[bk]
		if b == nil {
			continue
		}
		if !now.Before(b.until) {
			delete(r.bans, bk)
			fx = append(fx, r.endEffect(b))
			continue
		}
		b.refused++
		observed = observed || b.observed
		if !b.observed && (refuse == nil || b.until.After(refuse.until)) {
			refuse = b
		}
	}
	if refuse == nil {
		if observed {
			r.stats.inc(statLockoutRefusalsObserved)
		}
		return fx, nil
	}
	r.stats.inc(statLockoutRefusals)
	return fx, &LimitError{
		What:   "connect",
		Scope:  scopeLockedOut,
		Class:  c.name,
		Source: key.source,
		Limit:  "until " + refuse.until.UTC().Format(time.RFC3339),
		Track:  refuse.key.track.String(),
		Until:  refuse.until,
	}
}

// scopeLockedOut is LimitError.Scope for a connection refused because its
// source is locked out.
const scopeLockedOut = "locked-out"

// vouch records a command a source ran as a real identity.
func (r *reputation) vouch(ep endpoint) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mode() == BanOff {
		return
	}
	if _, key, ok := r.source(ep); ok {
		st := r.entry(key, ep.addr, false)
		st.lastVouch = time.Now()
		st.lastReal = st.lastVouch
	}
}

// registered counts a registration from ep until the returned release, and
// vouches for the source for VouchTime after that.
func (r *reputation) registered(ep endpoint) (release func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, key, ok := r.source(ep)
	if !ok {
		return func() {}
	}
	r.entry(key, ep.addr, false).liveRegs++
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			// The key the address has now: a reconfig since may have moved
			// the source, and its registrations with it.
			_, key, _ := r.source(ep)
			st := r.entry(key, ep.addr, false)
			if st.liveRegs > 0 {
				st.liveRegs--
			}
			st.lastVouch = time.Now()
		})
	}
}

// pendingCapHit notes that ep hit its per-source pending cap: for the next
// minute its handshakes that time out or are cut off are the broker's
// crowding, not its own doing.
func (r *reputation) pendingCapHit(ep endpoint) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, key, ok := r.source(ep)
	if !ok {
		return
	}
	if _, seen := r.pendingHits[key]; !seen && len(r.pendingHits) >= r.maxTracked() {
		return
	}
	r.pendingHits[key] = time.Now()
}

// vouchedFor reports whether ep's source is vouched for now.
func (r *reputation) vouchedFor(ep endpoint) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, key, ok := r.source(ep)
	if !ok {
		return false
	}
	st := r.sources[key]
	return st != nil && r.vouchedLocked(st, time.Now())
}

// classPendingCapHit notes that class hit its class-wide pending cap: for
// the next minute, handshakes from its sources that time out or are cut off
// are the class's crowding, as for pendingCapHit.
func (r *reputation) classPendingCapHit(class string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.classHits[class] = time.Now()
}

// setPolicy installs a reconfigured policy. Scores, strikes and lockouts
// carry over: clearing lockouts on reconfig would let every scanner back in.
// Sources and lockouts move to the keys the new classes and prefixes give
// them, merging where two now share one. A lockout lifts at once if its
// source is now exempt, or now in a class with that track off, and every
// lockout follows the new ban mode.
func (r *reputation) setPolicy(p *policy) {
	r.mu.Lock()
	r.pol = p
	mode := r.mode()
	now := time.Now()

	sources := make(map[srcKey]*srcState, len(r.sources))
	for _, st := range r.sources {
		k := keyIn(p.classify(st.addr), st.addr)
		if prev, ok := sources[k]; ok {
			prev.merge(st)
			continue
		}
		sources[k] = st
	}
	r.sources = sources

	var fx effects
	ended := func(b *ban, cause string) {
		if now.Before(b.until) {
			fx = append(fx, r.liftedEffect(b, cause, now))
		} else {
			fx = append(fx, r.endEffect(b))
		}
	}
	bans := make(map[banKey]*ban, len(r.bans))
	for _, b := range r.bans {
		c := p.classify(b.addr)
		switch {
		case mode == BanOff:
			ended(b, "mode_off")
			continue
		case b.addr.IsLoopback() && !p.limits.LimitLoopback:
			ended(b, "exempt")
			continue
		case !b.key.track.settings(&c.lim).Enabled:
			ended(b, "track_off")
			continue
		}
		b.observed = mode != BanEnforce
		nk := banKey{b.key.track, keyIn(c, b.addr)}
		prev, collides := bans[nk]
		if !collides {
			bans[nk] = b
			continue
		}
		// Two lockouts now on one source: the longer stands, at the higher
		// strike, and the other is recorded as lifted under the key it had.
		keep, drop := prev, b
		if b.until.After(prev.until) {
			keep, drop = b, prev
		}
		keep.strike = max(keep.strike, drop.strike)
		bans[nk] = keep
		ended(drop, "rekeyed")
	}
	for k, b := range bans {
		b.key = k
	}
	r.bans = bans
	r.mu.Unlock()
	fx.run()
}

// merge folds o, a source that now shares st's key, into st.
func (st *srcState) merge(o *srcState) {
	st.liveRegs += o.liveRegs
	st.lastVouch = later(st.lastVouch, o.lastVouch)
	st.lastReal = later(st.lastReal, o.lastReal)
	st.vouchNoted = later(st.vouchNoted, o.vouchNoted)
	for t := range numTracks {
		a, b := &st.tracks[t], &o.tracks[t]
		a.strikes = max(a.strikes, b.strikes)
		a.lastEnd = later(a.lastEnd, b.lastEnd)
		if b.level > a.level {
			a.level, a.at, a.reasons, a.details = b.level, b.at, b.reasons, b.details
		}
	}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// sweep ends expired lockouts, forgets sources with nothing left to
// remember, and summarises the minute's scoring.
func (r *reputation) sweep(now time.Time) {
	r.mu.Lock()
	var fx effects
	for bk, b := range r.bans {
		if !now.Before(b.until) {
			delete(r.bans, bk)
			fx = append(fx, r.endEffect(b))
		}
	}
	mem := r.banMemory()
	for key, st := range r.sources {
		if !r.evictable(key, st, now) {
			continue
		}
		keep := false
		for t := range numTracks {
			ts := &st.tracks[t]
			if ts.level > 0 {
				if lk := t.settings(&r.pol.classify(st.addr).lim); lk.Enabled {
					ts.drain(now, lk.PenaltyDecay)
				} else {
					ts.level, ts.reasons, ts.details = 0, nil, nil
				}
			}
			if ts.level > 0 || (ts.strikes > 0 && now.Sub(ts.lastEnd) <= mem) {
				keep = true
			}
		}
		if !keep {
			delete(r.sources, key)
		}
	}
	for key, t := range r.pendingHits {
		if now.Sub(t) >= time.Minute {
			delete(r.pendingHits, key)
		}
	}
	for class, t := range r.classHits {
		if now.Sub(t) >= time.Minute {
			delete(r.classHits, class)
		}
	}
	untracked, unenforced, scores := r.untracked, r.unenforced, r.classScores
	r.untracked, r.unenforced, r.classScores = 0, 0, map[string]*[numTracks]int{}
	nbans := len(r.bans)
	r.mu.Unlock()
	fx.run()

	if r.log == nil {
		return
	}
	if untracked > 0 {
		r.log.Warn("lockout scoring skipped sources past the tracking limit; they are counted in their class but never locked out",
			"events", untracked, "limit_knob", knobMaxTracked)
	}
	if unenforced > 0 {
		r.log.Warn("lockouts not enforced: the lockout table is full", "lockouts", unenforced, "limit_knob", knobMaxBanned)
	}
	if len(scores) > 0 {
		classes := make([]string, 0, len(scores))
		for c := range scores {
			classes = append(classes, c)
		}
		sort.Strings(classes)
		var total [numTracks]int
		for _, c := range classes {
			s := scores[c]
			total[trackProbe] += s[trackProbe]
			total[trackAuth] += s[trackAuth]
			r.log.Info("lockout scores", "class", c, "probe", s[trackProbe], "auth", s[trackAuth])
		}
		r.log.Info("lockout scores", "class", "(all)", "probe", total[trackProbe], "auth", total[trackAuth],
			"locked_out", nbans)
	}
}

// lockoutCount is how many lockouts are held, for tests.
func (r *reputation) lockoutCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bans)
}

// The effects below build their log line and journal record from values
// captured under the lock; they run after it is released.

func (r *reputation) modeName(observed bool) string {
	if observed {
		return string(BanObserve)
	}
	return string(BanEnforce)
}

func outcome(observed bool) string {
	if observed {
		return "observed"
	}
	return "enforced"
}

func (r *reputation) startEffect(b *ban, reasons, details map[string]int) func() {
	j, log := r.journal, r.log
	src, class, addr, t := b.key.src.source, b.key.src.class, b.addr, b.key.track
	start, until, strike, observed := b.start, b.until, b.strike, b.observed
	mode := r.modeName(observed)
	asns, orgs := b.asns, r.orgs.Load()
	tier, shrink := b.tier, b.asnShrink
	return func() {
		summary := scoreSummary(t, reasons, details)
		if log != nil {
			msg := "source locked out"
			if observed {
				msg = "source would be locked out (observe mode)"
			}
			attrs := []any{"source", src, "class", class, "track", t.String(), "duration", until.Sub(start),
				"until", until.UTC().Format(time.RFC3339), "strike", strike, "score", summary}
			if tier != "" {
				attrs = append(attrs, "tier", tier)
			}
			if shrink > 0 {
				attrs = append(attrs, "asn_budget_halvings", shrink)
			}
			log.Warn(msg, withASN(attrs, asns, orgs)...)
		}
		if j == nil {
			return
		}
		e := audit.NewAppEvent(recordLockoutStart, "")
		e.Time = start
		e.Outcome = outcome(observed)
		e.Reason = t.String()
		e.Subject = src
		e.Peer = addr.String()
		e.Details = map[string]any{
			"Class":    class,
			"Duration": int64(until.Sub(start) / time.Second),
			"Until":    until.Unix(),
			"Strike":   strike,
			"Mode":     mode,
			"Reasons":  countsAd(reasons),
		}
		if len(details) > 0 {
			e.Details[detailName(t)] = countsAd(details)
		}
		if tier != "" {
			e.Details["Tier"] = tier
		}
		if shrink > 0 {
			e.Details["ASNBudgetShrink"] = shrink
		}
		addASNDetail(e.Details, asns)
		j.RecordApp(context.Background(), e)
	}
}

// withASN adds a source's origin ASNs to a log line's attributes, when the
// prefix-to-AS table lists it, and the organizations that hold them, when
// the AS organizations table names them. Only log lines name the
// organizations; journal records carry the ASNs alone.
func withASN(attrs []any, asns []uint32, orgs *ASNOrgTable) []any {
	if len(asns) == 0 {
		return attrs
	}
	attrs = append(attrs, "asn", asn.OriginText(asns))
	if o := orgs.Describe(asns); o != "" {
		attrs = append(attrs, "asn_org", o)
	}
	return attrs
}

// addASNDetail adds a source's origin ASNs to a journal record's Details,
// when the prefix-to-AS table lists it.
func addASNDetail(d map[string]any, asns []uint32) {
	if len(asns) > 0 {
		d["ASNs"] = originList(asns)
	}
}

func (r *reputation) endEffect(b *ban) func() {
	j, log := r.journal, r.log
	src, class, addr, t := b.key.src.source, b.key.src.class, b.addr, b.key.track
	start, until, strike, observed, refused := b.start, b.until, b.strike, b.observed, b.refused
	asns, orgs := b.asns, r.orgs.Load()
	return func() {
		if log != nil {
			log.Info("source lockout ended", withASN([]any{"source", src, "class", class, "track", t.String(),
				"mode", r.modeName(observed), "refused", refused}, asns, orgs)...)
		}
		if j == nil {
			return
		}
		e := audit.NewAppEvent(recordLockoutEnd, "")
		e.Time = until
		e.Outcome = outcome(observed)
		e.Reason = t.String()
		e.Subject = src
		e.Peer = addr.String()
		e.Details = map[string]any{
			"Class":    class,
			"Duration": int64(until.Sub(start) / time.Second),
			"Strike":   strike,
			"Mode":     r.modeName(observed),
			"Refused":  refused,
		}
		addASNDetail(e.Details, asns)
		j.RecordApp(context.Background(), e)
	}
}

// liftedActor is the journal's Actor for a lockout a reconfig lifted.
const liftedActor = "daemon"

func (r *reputation) liftedEffect(b *ban, cause string, now time.Time) func() {
	j, log := r.journal, r.log
	src, class, addr, t := b.key.src.source, b.key.src.class, b.addr, b.key.track
	strike, observed, refused := b.strike, b.observed, b.refused
	asns, orgs := b.asns, r.orgs.Load()
	return func() {
		if log != nil {
			log.Info("source lockout lifted by reconfig", withASN([]any{"source", src, "class", class, "track", t.String(),
				"cause", cause, "refused", refused}, asns, orgs)...)
		}
		if j == nil {
			return
		}
		e := audit.NewAppEvent(recordLockoutLifted, liftedActor)
		e.Time = now
		e.Outcome = outcome(observed)
		e.Reason = t.String()
		e.Subject = src
		e.Peer = addr.String()
		e.Details = map[string]any{
			"Class":   class,
			"Cause":   cause,
			"Strike":  strike,
			"Mode":    r.modeName(observed),
			"Refused": refused,
		}
		addASNDetail(e.Details, asns)
		j.RecordApp(context.Background(), e)
	}
}

func (r *reputation) vouchedEffect(bk banKey, addr netip.Addr, regs int, lastVouch time.Time,
	reasons, details map[string]int, now time.Time) func() {
	j, log := r.journal, r.log
	class := bk.src.class
	asns, orgs := r.pol.origins(addr), r.orgs.Load()
	return func() {
		summary := scoreSummary(bk.track, reasons, details)
		if log != nil {
			log.Warn("source would be locked out, but is vouched for", withASN([]any{"source", bk.src.source, "class", class,
				"track", bk.track.String(), "registrations", regs, "last_vouch", lastVouch.UTC().Format(time.RFC3339),
				"score", summary}, asns, orgs)...)
		}
		if j == nil {
			return
		}
		e := audit.NewAppEvent(recordLockoutVouched, "")
		e.Time = now
		e.Outcome = "vouched"
		e.Reason = bk.track.String()
		e.Subject = bk.src.source
		e.Peer = addr.String()
		e.Details = map[string]any{
			"Class":         class,
			"Registrations": regs,
			"LastVouch":     lastVouch.Unix(),
			"Reasons":       countsAd(reasons),
		}
		if len(details) > 0 {
			e.Details[detailName(bk.track)] = countsAd(details)
		}
		addASNDetail(e.Details, asns)
		j.RecordApp(context.Background(), e)
	}
}

func detailName(t track) string {
	if t == trackProbe {
		return "Fingerprints"
	}
	return "Methods"
}

func countsAd(m map[string]int) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// scoreSummary renders what a source was scored for, most frequent first:
// "probe: non_cedar ×4 (tls ×3, http ×1)".
func scoreSummary(t track, reasons, details map[string]int) string {
	s := t.String() + ": " + countsText(reasons)
	if len(details) > 0 {
		s += " (" + countsText(details) + ")"
	}
	return s
}

func countsText(m map[string]int) string {
	type kv struct {
		k string
		n int
	}
	var all []kv
	for k, n := range m {
		all = append(all, kv{k, n})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].n > all[j].n || (all[i].n == all[j].n && all[i].k < all[j].k) })
	parts := make([]string, len(all))
	for i, e := range all {
		parts[i] = fmt.Sprintf("%s ×%d", e.k, e.n)
	}
	return strings.Join(parts, ", ")
}
