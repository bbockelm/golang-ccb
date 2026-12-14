package ccbserver

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// Admission priorities under pressure.
//
// Sources in known blocks (trust.go) and the rest -- unknown -- are two tiers.
// While a resource shared before authorization is less than three quarters
// full, the tiers change nothing. Past that, a new unknown connection, pipe
// or session, or more bytes for an unknown one, is refused once everything
// unknown together holds its slice of the resource, Limits.UnknownShare per
// cent of it; known sources may use the rest. The resources are the limit on
// carrier pipes not yet authorized, the class-wide pending cap, the class-wide
// and broker-wide caps on bytes held before authorization, and the limit on
// HTTPS carrier sessions. Fair share (pending_bytes.go) then applies within a
// source's tier. Until some block is known, every source is unknown and the
// tiers change nothing.
//
// With a prefix-to-AS table loaded, every source also counts against
// budgets for its origin ASNs (asnKey): Limits.ASNShare per cent of its
// class's pending cap (TCP connections), of its class's cap on bytes held
// before authorization, and of the carrier listener's limit on pipes not yet
// authorized. Only unknown sources are refused at it, so a lockout of any
// source halves its key's budget, down to a sixteenth, whether or not the
// key has known blocks: they are admitted whatever the budget. A key with a
// known block is halved at most twice (to a quarter), one with none at most
// four times (to a sixteenth). It doubles back for each hour without one.
//
// These refusals are for capacity: they never score.

// Defaults for the tiers and the per-ASN budgets, in per cent.
const (
	DefaultUnknownShare = 15
	DefaultASNShare     = 25
)

// tierPressureNum/Den is the share of a resource in use from which the
// unknown tier is held to its slice.
const tierPressureNum, tierPressureDen = 3, 4

// overPressure reports whether used of capacity c is past three quarters.
func overPressure(used, c int64) bool {
	return c > 0 && used*tierPressureDen > c*tierPressureNum
}

// unknownSlice is the share of a resource of capacity c the unknown tier may
// hold under pressure: share per cent of it, at least one.
func unknownSlice(c int64, share int) int64 {
	return max(c*int64(share)/100, 1)
}

// Per-ASN budgets.
const (
	// maxASNShrink is how many times a budget may be halved, and
	// maxKnownASNShrink how many times one whose key has known blocks may
	// be: a large shared network (a cloud provider's) is locked out of
	// somewhere all the time, and a site there not yet known shares its
	// budget with every unknown source in it.
	maxASNShrink      = 4
	maxKnownASNShrink = 2
	// asnRecovery is how long after its last shrink a budget doubles back.
	asnRecovery = time.Hour
	// minASNPending and minASNBytes are the least a shrunk budget allows.
	minASNPending = 4
	minASNBytes   = pendingBytesFairFloor
)

// asnBudgetCap is the budget for one ASN key, share per cent of the class's
// cap c, halved level times, but not below floor (or c's share, if that is
// less). 0 is none.
func asnBudgetCap(c int64, share, level int, floor int64) int64 {
	if c <= 0 || share <= 0 {
		return 0
	}
	base := max(c*int64(share)/100, 1)
	v := base >> level
	if v < floor {
		v = min(floor, base)
	}
	return v
}

// asnShrinks holds the per-ASN budgets halved by lockouts.
type asnShrinks struct {
	mu sync.Mutex
	m  map[string]*asnShrink
}

type asnShrink struct {
	level int
	at    time.Time // the last shrink, or the last step back
}

// levelLocked is k's shrink level now: one less for every asnRecovery since
// its last shrink.
func (s *asnShrinks) levelLocked(k string, now time.Time) int {
	sh := s.m[k]
	if sh == nil {
		return 0
	}
	for sh.level > 0 && now.Sub(sh.at) >= asnRecovery {
		sh.level--
		sh.at = sh.at.Add(asnRecovery)
	}
	if sh.level == 0 {
		delete(s.m, k)
		return 0
	}
	return sh.level
}

func (s *asnShrinks) level(k string, now time.Time) int {
	if k == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.levelLocked(k, now)
}

// shrink halves k's budget once more, to at most limit halvings, and
// returns its level.
func (s *asnShrinks) shrink(k string, now time.Time, limit int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*asnShrink{}
	}
	lvl := s.levelLocked(k, now)
	sh := s.m[k]
	if sh == nil {
		sh = &asnShrink{}
		s.m[k] = sh
	}
	// A key held to fewer halvings than it has (it gained a known block
	// since) keeps them, but reads as no more than its limit.
	sh.level = max(min(lvl+1, limit), min(lvl, maxASNShrink))
	sh.at = now
	return min(sh.level, limit)
}

// shrunk counts the ASN keys whose budgets are shrunk now.
func (s *asnShrinks) shrunk(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k := range s.m {
		if s.levelLocked(k, now) > 0 {
			n++
		}
	}
	return n
}

// now is the clock of the trust store and the per-ASN budgets.
func (l *limiter) now() time.Time {
	if l == nil || l.blocks == nil {
		return time.Now()
	}
	return l.blocks.now()
}

// tiersActive reports whether the tiers apply under p: Limits.UnknownShare
// is set and some block is known.
func (l *limiter) tiersActive(p *policy) bool {
	return p.limits.UnknownShare > 0 && p.limits.UnknownShare < 100 && l.blocks.anyKnown()
}

// unknownFor reports whether ep is in the unknown tier.
func (l *limiter) unknownFor(ep endpoint) bool {
	return !l.blocks.known(ep.addr)
}

// tierName names a tier for logs and records.
func tierName(unknown bool) string {
	if unknown {
		return "unknown"
	}
	return "known"
}

// asnShrinkLimit is how many times the budget of the ASN key k may be
// halved: maxKnownASNShrink if k has a known block, maxASNShrink if not.
func (l *limiter) asnShrinkLimit(k string) int {
	if l.blocks.asnKnown(k) {
		return maxKnownASNShrink
	}
	return maxASNShrink
}

// asnLevel is how many times the budget of the ASN key k is halved now,
// within asnShrinkLimit: a key that became known after it was halved more
// gets the higher floor at once.
func (l *limiter) asnLevel(k string, now time.Time) int {
	lvl := l.asn.level(k, now)
	if lvl == 0 {
		return 0
	}
	return min(lvl, l.asnShrinkLimit(k))
}

// asnPendingCap is the per-ASN budget for pending connections in class c, for
// the ASN key k.
func (l *limiter) asnPendingCap(p *policy, c *compiledClass, k string, now time.Time) int {
	return int(asnBudgetCap(int64(c.lim.MaxPendingClass), p.limits.ASNShare, l.asnLevel(k, now), minASNPending))
}

// asnBytesCap is the per-ASN budget for bytes held in class c, for the ASN
// key k.
func (l *limiter) asnBytesCap(p *policy, c *compiledClass, k string, now time.Time) int64 {
	return asnBudgetCap(c.lim.MaxPendingBytesClass, p.limits.ASNShare, l.asnLevel(k, now), minASNBytes)
}

// pendingPriority is what a pending connection or pipe counts toward beyond
// its source and class: the unknown tier's count in its class, if it is
// unknown, and its ASN key's, if the table lists it; and what refuses it.
type pendingPriority struct {
	ep       endpoint
	class    countKey
	classCap int
	tier     countKey // zero for a known source
	asn      countKey // zero when the table does not list it
	asnCap   int      // 0 for a known source, or no budget
}

// pendingPriorityFor is the pendingPriority of a pending connection from ep,
// of class c, under p. The caller holds l.mu.
func (l *limiter) pendingPriorityFor(p *policy, c *compiledClass, ep endpoint, classKey countKey, now time.Time) pendingPriority {
	pr := pendingPriority{ep: ep, class: classKey, classCap: c.lim.MaxPendingClass}
	unknown := l.unknownFor(ep)
	if unknown {
		pr.tier = countKey{kind: classKey.kind, scope: scopeTier, class: c.name}
	}
	if k := asnKey(p.asn, ep.addr); k != "" {
		pr.asn = countKey{kind: classKey.kind, scope: scopeASN, class: c.name, source: k}
		if unknown {
			pr.asnCap = l.asnPendingCap(p, c, k, now)
		}
	}
	return pr
}

// counted is the extra counters the connection is counted in.
func (pr pendingPriority) counted() []countKey {
	var out []countKey
	for _, k := range []countKey{pr.tier, pr.asn} {
		if k != (countKey{}) {
			out = append(out, k)
		}
	}
	return out
}

// pendingPriorityRefusalLocked refuses a pending connection over the unknown
// tier's slice of its class's pending cap, under pressure, or over its ASN
// key's budget. The caller holds l.mu.
func (l *limiter) pendingPriorityRefusalLocked(p *policy, prio []pendingPriority) *LimitError {
	active := l.tiersActive(p)
	for _, pr := range prio {
		source := firstSource([]endpoint{pr.ep})
		c := int64(pr.classCap)
		if active && pr.tier != (countKey{}) && c > 0 && overPressure(int64(l.counts[pr.class]+1), c) {
			if slice := unknownSlice(c, p.limits.UnknownShare); int64(l.counts[pr.tier]+1) > slice {
				return tierRefusal(string(pr.class.kind), scopeTier, pr.class.class, source, slice, c, false)
			}
		}
		if pr.asnCap > 0 && l.counts[pr.asn] >= pr.asnCap {
			return asnRefusal(string(pr.class.kind), pr.class.class, source, pr.asn.source,
				p.origins(pr.ep.addr), int64(pr.asnCap), false)
		}
	}
	return nil
}

// lockedOut is reputation's hook for a lockout starting: it notes the lockout
// against the source's block, which may demote it, and halves the source's
// ASN budget, which only ever refuses unknown sources. It returns the tier the
// source was in, the ASN budget's new shrink level (0 if unchanged), and the
// demotion's log line and record, if any. A lockout observe mode only
// records does neither: observe mode refuses nothing. It is called with the
// reputation's lock held, and takes only leaf locks.
func (l *limiter) lockedOut(p *policy, a netip.Addr, source string, observed bool) (tier string, shrink int, fx func()) {
	tier = tierName(!l.blocks.known(a))
	if observed {
		return tier, 0, nil
	}
	fx = l.blocks.lockout(a, source)
	if k := asnKey(p.asn, a); k != "" && p.limits.ASNShare > 0 {
		shrink = l.asn.shrink(k, l.now(), l.asnShrinkLimit(k))
		l.refusals.stats.inc(statASNBudgetShrinks)
	}
	return tier, shrink, fx
}

// noteTrusted notes that a connection or pipe from ep was authorized as a
// real identity, and records the block it is in becoming known.
func (l *limiter) noteTrusted(ep endpoint, cause string) {
	if ep.exempt || ep.noSource || !ep.addr.IsValid() {
		return
	}
	if l.blocks.success(ep.addr) {
		l.blocks.knownEffect(ep.addr, cause)()
	}
}

// describeAddr is the class and origins of a, for a trust record.
func (l *limiter) describeAddr(a netip.Addr) (string, []uint32) {
	p := l.policy()
	return p.classify(a).name, p.origins(a)
}

// tierRefusal is a refusal for the unknown tier's slice of a resource of
// capacity c.
func tierRefusal(what string, scope limitScope, class, source string, slice, c int64, bytes bool) *LimitError {
	lim := fmt.Sprintf("%d of %d at once for unknown networks", slice, c)
	if bytes {
		lim = fmt.Sprintf("%s of %s at once for unknown networks", byteText(float64(slice)), byteText(float64(c)))
	}
	return &LimitError{What: what, Scope: scope.String(), Class: class, Source: source, Limit: lim, AtCap: true,
		tier: tierName(true)}
}

// asnRefusal is a refusal at an ASN key's budget.
func asnRefusal(what, class, source, key string, asns []uint32, budget int64, bytes bool) *LimitError {
	lim := fmt.Sprintf("%d at once for %s", budget, key)
	if bytes {
		lim = fmt.Sprintf("%s at once for %s", byteText(float64(budget)), key)
	}
	return &LimitError{What: what, Scope: scopeASN.String(), Class: class, Source: source, Limit: lim, AtCap: true,
		tier: tierName(true), asn: key, asns: asns}
}

// Records of refusals for the unknown tier's slice and the ASN budgets.
//
// They are summarised: one record per resource, class and ASN key each
// minute there were any, with a count and the busiest sources, so a flood
// does not flood the journal.

// recordAdmissionLimited is the summary record's type.
const recordAdmissionLimited = "app.ccb.admission.limited"

type priorityAgg struct {
	first   *LimitError
	count   int
	sources map[string]int
	// folded holds the ASN keys folded into an "others" summary, up to
	// maxPriorityKeys of them.
	folded map[string]bool
}

// fold adds the ASN key k to an "others" summary's keys.
func (a *priorityAgg) fold(k string) {
	if a.folded == nil {
		a.folded = map[string]bool{}
	}
	if len(a.folded) < maxPriorityKeys {
		a.folded[k] = true
	}
}

// notePriority adds a refusal by the tiers or an ASN budget to the minute's
// summary.
func (r *refusalLog) notePriority(e *LimitError) {
	switch e.Scope {
	case scopeTier.String():
		r.stats.inc(statTierRefusals)
	case scopeASN.String():
		r.stats.inc(statASNBudgetRefusals)
	default:
		return
	}
	key := e.What + "|" + e.Scope + "|" + e.Class + "|" + e.asn
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.prio == nil {
		r.prio = map[string]*priorityAgg{}
	}
	a := r.prio[key]
	if a == nil && len(r.prio) >= maxPriorityKeys && e.asn != "" {
		// Too many keys this minute: into the resource's "others".
		key = e.What + "|" + e.Scope + "|" + e.Class + "|" + othersASNKey
		if a = r.prio[key]; a == nil {
			first := *e
			first.asn, first.asns, first.Limit = othersASNKey, nil, ""
			a = &priorityAgg{first: &first, sources: map[string]int{}}
			r.prio[key] = a
		}
		a.fold(e.asn)
	}
	if a == nil {
		a = &priorityAgg{first: e, sources: map[string]int{}}
		r.prio[key] = a
	}
	a.count++
	if _, ok := a.sources[e.Source]; ok || len(a.sources) < maxSummarisedSources {
		a.sources[e.Source]++
	}
}

// Bounds on the summary records: at most maxPriorityKeys resource, class
// and ASN keys are tracked in a minute (more fold into the "others" of their
// resource and class at once), and each minute records at most
// maxRecordedASNKeys ASN keys per resource and class, the busiest, with the
// rest folded into one "others" record.
const (
	maxPriorityKeys    = 4096
	maxRecordedASNKeys = 10
	othersASNKey       = "others"
)

// flushPriority writes the minute's summary records.
func (r *refusalLog) flushPriority(now time.Time) {
	r.mu.Lock()
	agg, j := r.prio, r.journal
	r.prio = nil
	r.mu.Unlock()
	if j == nil || len(agg) == 0 {
		return
	}
	// Group the ASN budgets' refusals by resource and class, busiest first.
	groups := map[string][]*priorityAgg{}
	var tier []*priorityAgg
	for _, a := range agg {
		if a.first.Scope != scopeASN.String() {
			tier = append(tier, a)
			continue
		}
		g := a.first.What + "|" + a.first.Class
		groups[g] = append(groups[g], a)
	}
	var out []*priorityAgg
	sort.Slice(tier, func(i, k int) bool {
		return tier[i].first.What+tier[i].first.Class < tier[k].first.What+tier[k].first.Class
	})
	out = append(out, tier...)
	names := make([]string, 0, len(groups))
	for g := range groups {
		names = append(names, g)
	}
	sort.Strings(names)
	for _, g := range names {
		as := groups[g]
		sort.Slice(as, func(i, k int) bool {
			if (as[i].first.asn == othersASNKey) != (as[k].first.asn == othersASNKey) {
				return as[k].first.asn == othersASNKey
			}
			return as[i].count > as[k].count || (as[i].count == as[k].count && as[i].first.asn < as[k].first.asn)
		})
		n := min(len(as), maxRecordedASNKeys)
		if as[n-1].first.asn == othersASNKey {
			n--
		}
		out = append(out, as[:n]...)
		if rest := as[n:]; len(rest) > 0 {
			out = append(out, foldOthers(rest))
		}
	}
	for _, a := range out {
		j.RecordApp(context.Background(), a.record(now))
	}
}

// foldOthers folds the summaries as of one resource and class into one, for
// the ASN key "others".
func foldOthers(as []*priorityAgg) *priorityAgg {
	first := *as[0].first
	first.asn, first.asns, first.Limit = othersASNKey, nil, ""
	o := &priorityAgg{first: &first, sources: map[string]int{}}
	for _, a := range as {
		o.count += a.count
		if a.first.asn == othersASNKey {
			for k := range a.folded {
				o.fold(k)
			}
		} else {
			o.fold(a.first.asn)
		}
		for src, n := range a.sources {
			if _, ok := o.sources[src]; ok || len(o.sources) < maxSummarisedSources {
				o.sources[src] += n
			}
		}
	}
	return o
}

// record is the summary record for a.
func (a *priorityAgg) record(now time.Time) audit.AppEvent {
	e := audit.NewAppEvent(recordAdmissionLimited, "")
	e.Time = now
	e.Outcome = "refused"
	e.Reason = "unknown_share"
	if a.first.Scope == scopeASN.String() {
		e.Reason = "asn_budget"
	}
	e.Subject = a.first.What
	e.Details = map[string]any{
		"Class":   a.first.Class,
		"Tier":    a.first.tier,
		"Refused": a.count,
		"Sources": len(a.sources),
		"Top":     topSources(a.sources, 5),
	}
	if a.first.Limit != "" {
		e.Details["Limit"] = a.first.Limit
	}
	if a.first.asn != "" {
		e.Details["ASNKey"] = a.first.asn
		addASNDetail(e.Details, a.first.asns)
	}
	if a.first.asn == othersASNKey {
		e.Details["ASNKeys"] = len(a.folded)
	}
	return e
}

// topSources renders the n busiest sources: "192.0.2.1=4 192.0.2.2=1".
func topSources(m map[string]int, n int) string {
	type sc struct {
		s string
		n int
	}
	all := make([]sc, 0, len(m))
	for s, c := range m {
		all = append(all, sc{s, c})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].n > all[j].n || (all[i].n == all[j].n && all[i].s < all[j].s) })
	parts := make([]string, 0, n)
	for i, t := range all {
		if i == n {
			break
		}
		parts = append(parts, fmt.Sprintf("%s=%d", t.s, t.n))
	}
	return strings.Join(parts, " ")
}

// tierUsage is what the unknown tier holds of the pending caps and bytes,
// summed over classes, for the collector ad.
func (l *limiter) tierUsage() (pending int, bytes int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, n := range l.counts {
		if k.kind == kindPending && k.scope == scopeTier {
			pending += n
		}
	}
	return pending, l.bytes[countKey{kind: kindPendingBytes, scope: scopeTierTotal}]
}

// carrierUnauthorizedLimit is the carrier listener's limit on pipes not yet
// authorized, as wscarrier resolves it; 0 when it has none: with no carrier
// listener, or one that checks a token.
func (s *Server) carrierUnauthorizedLimit() int {
	if !isHTTPCarrierListen(s.cfg.CarrierListen) || (s.cfg.CarrierTokenVerify != nil && !s.cfg.CarrierUnauthenticated) {
		return 0
	}
	if s.cfg.CarrierMaxUnauthorized > 0 {
		return s.cfg.CarrierMaxUnauthorized
	}
	sessions := s.cfg.CarrierMaxSessions
	if sessions <= 0 {
		sessions = wscarrier.DefaultMaxSessions
	}
	return wscarrier.UnauthorizedLimit(sessions)
}

// carrierHTTPSLimit is the limit on HTTPS carrier sessions, as httpcarrier
// resolves it.
func (s *Server) carrierHTTPSLimit() int {
	if s.cfg.CarrierHTTPSMaxSessions > 0 {
		return s.cfg.CarrierHTTPSMaxSessions
	}
	return httpcarrier.DefaultMaxSessions
}

// isHTTPCarrierListen reports whether listen is a WebSocket or HTTPS carrier
// address.
func isHTTPCarrierListen(listen string) bool {
	for _, p := range []string{"ws://", "wss://", "http://", "https://"} {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(listen)), p) {
			return true
		}
	}
	return false
}

// knownLogEvery bounds the log line naming the known ASNs.
const knownLogEvery = 10 * time.Minute

// maxLoggedASNs bounds the ASNs named in that line.
const maxLoggedASNs = 50

// logKnownASNs logs how many blocks are known, and in which ASNs, at startup
// and, at most every knownLogEvery, when the policy is reconfigured.
func (s *Server) logKnownASNs(startup bool) {
	now := time.Now()
	if last := s.knownLogged.Load(); !startup && last != 0 && now.Sub(time.Unix(0, last)) < knownLogEvery {
		return
	}
	s.knownLogged.Store(now.UnixNano())
	blocks, asns := s.limits.blocks.counts()
	if s.limits.policy().asn == nil {
		s.log.Info("known address blocks", "blocks", blocks, "asn_table", "none")
		return
	}
	attrs := []any{"blocks", blocks, "asns", asns}
	if asns > 0 {
		list := s.limits.blocks.knownASNs()
		more := ""
		if len(list) > maxLoggedASNs {
			more = fmt.Sprintf(" and %d more", len(list)-maxLoggedASNs)
			list = list[:maxLoggedASNs]
		}
		attrs = append(attrs, "list", strings.Join(list, " ")+more)
	}
	s.log.Info(fmt.Sprintf("known address blocks: the pool is these %d ASNs", asns), attrs...)
}

// publishPriorities adds the admission priorities' state to the collector
// ad: the blocks and ASNs known, what the unknown tier holds of each
// resource it gets a slice of, the ASN budgets shrunk now, the HTTPS
// allowances raised, and what authorized HTTPS sessions hold.
func (s *Server) publishPriorities(ad *classad.ClassAd) {
	blocks, asns := s.limits.blocks.counts()
	ad.InsertAttr("CCBKnownBlocks", int64(blocks))
	ad.InsertAttr("CCBKnownASNs", int64(asns))
	pending, bytes := s.limits.tierUsage()
	ad.InsertAttr("CCBUnknownPending", int64(pending))
	ad.InsertAttr("CCBUnknownPendingBytes", bytes)
	ad.InsertAttr("CCBASNBudgetsShrunk", int64(s.limits.asn.shrunk(s.limits.now())))
	if s.pipes != nil {
		pipes, https := s.pipes.unknownHeld()
		ad.InsertAttr("CCBUnknownCarrierPipes", int64(pipes))
		ad.InsertAttr("CCBUnknownHTTPSSessions", int64(https))
		ad.InsertAttr("CCBHTTPSAllowancesRaised", int64(s.pipes.httpsRaised()))
	}
	if h := s.httpsCarrier.Load(); h != nil {
		ad.InsertAttr("CCBHTTPSAuthorizedBytes", h.AuthorizedBytes())
		ad.InsertAttr("CCBHTTPSAuthorizedWindow", int64(h.AuthorizedWindow()))
	}
}
