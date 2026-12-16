package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/htcondor/golang-htcondor/audit"
	"golang.org/x/time/rate"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// defaultClassName labels sources in no configured class.
const defaultClassName = "DEFAULT"

// limitKind names what a bucket or counter limits.
type limitKind string

const (
	kindConnect      limitKind = "connect"
	kindRegister     limitKind = "register"
	kindRequest      limitKind = "request"
	kindProxyConnect limitKind = "proxy_connect"
	kindBandwidth    limitKind = "bandwidth"
	// kindPipeChurn is spent by a carrier pipe that closes before its peer
	// is authorized (ClassLimits.PipeChurn).
	kindPipeChurn limitKind = "carrier pipes closed before authorization"
	// kindPipeChurnVouched is kindPipeChurn for a source a real identity
	// vouches for: vouchedChurnFactor times the rate and the burst.
	kindPipeChurnVouched limitKind = "carrier pipes closed before authorization, vouched source"

	kindPending       limitKind = "pending connections"
	kindPendingPipes  limitKind = "pending carrier pipes"
	kindRegistrations limitKind = "registrations"
	kindSplices       limitKind = "relayed connections"
)

// perSourceOnly reports whether a count of kind has no broker-wide count,
// and no class-wide one but kindPending's for TCP connections
// (MaxPendingClass).
func (k limitKind) perSourceOnly() bool { return k == kindPending || k == kindPendingPipes }

// limitScope says whose bucket or counter a limit draws on.
type limitScope int

const (
	scopeSource limitScope = iota
	scopeClass
	scopeTotal
	// scopeTier and scopeTierTotal count what the unknown tier holds in a
	// class and broker-wide; scopeASN what an ASN key holds in a class
	// (tiers.go).
	scopeTier
	scopeTierTotal
	scopeASN
	// scopeJobs is the part of a broker-wide limit that jobs' flows may use,
	// and scopeIdentity the part of that for one peer's jobs.
	scopeJobs
	scopeIdentity
)

func (s limitScope) String() string {
	switch s {
	case scopeSource:
		return "per-source"
	case scopeClass:
		return "per-class"
	case scopeTier, scopeTierTotal:
		return "unknown-share"
	case scopeASN:
		return "per-asn"
	case scopeJobs:
		return "jobs'"
	case scopeIdentity:
		return "per-identity"
	default:
		return "broker-wide"
	}
}

// overflowSource is the shared source key for sources beyond MaxTrackedSources.
const overflowSource = "overflow"

// LimitError reports an operation refused by a rate limit or a cap.
type LimitError struct {
	What   string // e.g. "request", "registrations"
	Scope  string // "per-source", "per-class", "broker-wide", "per-target"
	Class  string
	Source string
	Limit  string // the limit, rendered
	// Track is the lockout track ("probe" or "auth") for a connection
	// refused because its source is locked out (Scope "locked-out").
	Track string

	// Until is when the lockout ends, for Scope "locked-out".
	Until time.Time
	// Wait is how long until the rate limit would admit the operation, when
	// it is known.
	Wait time.Duration
	// AtCap marks a refusal by a cap on what is held at once.
	AtCap bool

	// tier is the tier the refused source was in, and asn and asns the ASN
	// key and origins whose budget refused it, for a refusal by the tiers or
	// an ASN budget (tiers.go).
	tier string
	asn  string
	asns []uint32

	// spreadOn and refusedAt are the bucket shared by many sources that
	// refused a rate, and when: spreadWait gives the refusal a place on its
	// tail. Refusals that tell no one a Retry-After never take one.
	spreadOn  *bucket
	refusedAt time.Time
}

// spreadWait sets Wait to a place on the shared bucket's tail, for a
// refusal about to tell its peer a Retry-After. It does nothing for a
// refusal on a source's own bucket, whose Wait is already its own.
func (e *LimitError) spreadWait() {
	if e.spreadOn != nil {
		e.Wait = e.spreadOn.waitFor(e.refusedAt, e.Wait)
		e.spreadOn = nil
	}
}

// RetryAfter is how long the refused peer should wait: until its lockout
// ends, or until the rate limit admits it. It is 0 for a cap, which is
// Busy instead.
func (e *LimitError) RetryAfter() time.Duration {
	if e.Scope == scopeLockedOut {
		return max(time.Until(e.Until), 0)
	}
	return e.Wait
}

// Busy reports a refusal by a cap: the wait depends on how many others are
// refused, not on this peer.
func (e *LimitError) Busy() bool { return e.AtCap }

func (e *LimitError) Error() string {
	if e.Scope == scopeLockedOut {
		return fmt.Sprintf("locked out: %s from %s (class %s) refused %s after repeated %s failures",
			e.What, e.Source, e.Class, e.Limit, e.Track)
	}
	from := ""
	if e.Source != "" {
		from = " from " + e.Source
	}
	class := ""
	if e.Class != "" {
		class = " (class " + e.Class + ")"
	}
	return fmt.Sprintf("rate limited: %s%s%s is over its %s limit of %s", e.What, from, class, e.Scope, e.Limit)
}

// endpoint is one end of an operation, as the limits see it.
type endpoint struct {
	addr netip.Addr // invalid when the peer has no IP (a carrier stream, say)
	// noSource counts the endpoint against its class and the total but not a
	// per-source bucket. A connection arriving over a carrier is one: its
	// address is the carrier's, which fronts a whole cluster, so a per-source
	// limit sized for one host would throttle all of it.
	noSource bool
	// exempt counts the endpoint against nothing.
	exempt bool
	// job marks an end of a job's flow (forJob), and identity is who sent it
	// (forJobOf).
	job      bool
	identity string
}

// forJob is the endpoint as an end of a job's flow. The broker that carries
// jobs' flows also carries the pool's own connections, so the two are counted
// apart: a source's or a class's limits apply to each separately, and of the
// connections the whole broker may open or hold, jobs may have at most half
// (jobRate, jobCap). No endpoint is exempt: the peer is another broker, and the flow a stranger's.
func (ep endpoint) forJob() endpoint {
	if ep.exempt {
		ep = endpoint{noSource: true}
	}
	ep.job = true
	return ep
}

// forJobOf is forJob for a flow that the peer authenticated as identity sent.
// One identity's flows may use TotalLimits.JobIdentityShare of what jobs may.
func (ep endpoint) forJobOf(identity string) endpoint {
	ep = ep.forJob()
	ep.identity = identity
	return ep
}

// compiledClass is a NetworkClass ready to match.
type compiledClass struct {
	name string
	nets []netip.Prefix
	lim  ClassLimits
}

// policy is an immutable snapshot of Limits.
type policy struct {
	limits  Limits
	def     *compiledClass
	classes []*compiledClass

	// asn is the prefix-to-AS table, if one is loaded, and setClass the
	// class each of its origin sets belongs to (nil for none), when some
	// class lists ASNs.
	asn      *ASNTable
	setClass []*compiledClass
}

func compilePolicy(l Limits) (*policy, error) {
	if err := l.validate(); err != nil {
		return nil, err
	}
	p := &policy{limits: l, def: &compiledClass{name: defaultClassName, lim: l.Default}}
	byASN := map[uint32]int{}
	for i, c := range l.Classes {
		nets := make([]netip.Prefix, len(c.Networks))
		for i, n := range c.Networks {
			nets[i] = n.Masked()
		}
		p.classes = append(p.classes, &compiledClass{name: c.Name, nets: nets, lim: c.Limits})
		for _, n := range c.ASNs {
			byASN[n] = i
		}
	}
	p.asn = l.ASNTable
	if len(byASN) > 0 && p.asn == nil && !l.ASNDownload.Prefixes {
		return nil, fmt.Errorf("ccbserver: network classes list ASNs, but no prefix-to-AS table is loaded")
	}
	// Downloading, with no table yet: classes with ASNs match no source
	// until the first download.
	if len(byASN) > 0 && p.asn != nil {
		p.setClass = make([]*compiledClass, p.asn.OriginSets()+1)
		for i := range p.setClass {
			set := p.asn.OriginSet(uint32(i))
			// An address whose origins are in several classes belongs to
			// the first of them listed.
			first := len(p.classes)
			for _, n := range set {
				if c, ok := byASN[n]; ok && c < first {
					first = c
				}
			}
			if first < len(p.classes) {
				p.setClass[i] = p.classes[first]
			}
		}
	}
	return p, nil
}

// classify returns the class whose most specific network contains a or,
// when none does, the first class listing one of a's origin ASNs.
func (p *policy) classify(a netip.Addr) *compiledClass {
	if !a.IsValid() {
		return p.def
	}
	best, bestBits := p.def, -1
	for _, c := range p.classes {
		for _, n := range c.nets {
			if n.Addr().Is4() != a.Is4() {
				continue
			}
			if n.Bits() > bestBits && n.Contains(a) {
				best, bestBits = c, n.Bits()
			}
		}
	}
	if bestBits < 0 && p.setClass != nil {
		if c := p.setClass[p.asn.OriginSetOf(a)]; c != nil {
			return c
		}
	}
	return best
}

// origins returns a's origin ASNs in the policy's prefix-to-AS table, nil
// when there is no table or it does not list a.
func (p *policy) origins(a netip.Addr) []uint32 {
	if p.asn == nil || !a.IsValid() {
		return nil
	}
	return p.asn.Origins(a)
}

// sourceKey is the address masked to the class's source prefix.
func sourceKey(c *compiledClass, a netip.Addr) string {
	v4, v6 := c.lim.prefixBits()
	bits := v6
	if a.Is4() {
		bits = v4
	}
	if bits == a.BitLen() {
		return a.String()
	}
	return netip.PrefixFrom(a, bits).Masked().String()
}

type bucketKey struct {
	kind   limitKind
	scope  limitScope
	class  string
	source string
	job    bool // jobs' flows have buckets of their own
}

type bucket struct {
	lim  *rate.Limiter
	rate Rate
	key  bucketKey

	// tail spreads the waits given to refusals on a bucket many sources
	// share: each is told the time at the tail, which then moves on by one
	// operation's worth of the rate, so they do not all return at once.
	tailMu sync.Mutex
	tail   time.Time
}

// maxSpreadWait caps how far past the bucket's own delay the spread puts a
// refusal on a shared bucket, as wscarrier.MaxScheduledRetryAfter caps a
// schedule's.
const maxSpreadWait = wscarrier.MaxScheduledRetryAfter

// waitFor is how long a refusal at now should wait, delay being when the
// bucket would admit it: delay itself for a source's own bucket, and the
// spread time at the tail for a shared one. A source's pipe churn counts as
// shared: one address may front a whole site's inside brokers.
func (b *bucket) waitFor(now time.Time, delay time.Duration) time.Duration {
	if (b.key.scope == scopeSource && b.key.kind != kindPipeChurn && b.key.kind != kindPipeChurnVouched) || !b.rate.Limited() {
		return delay
	}
	b.tailMu.Lock()
	defer b.tailMu.Unlock()
	earliest := now.Add(delay)
	if b.tail.Before(earliest) {
		b.tail = earliest
	}
	if limit := now.Add(max(maxSpreadWait, delay)); b.tail.After(limit) {
		b.tail = limit
	}
	d := b.tail.Sub(now)
	b.tail = b.tail.Add(time.Duration(float64(time.Second) / b.rate.PerSecond))
	return d
}

type countKey struct {
	kind   limitKind
	scope  limitScope
	class  string
	source string
	job    bool // jobs' flows are counted apart
}

// limiter enforces a Limits policy.
type limiter struct {
	log *slog.Logger

	// reconfig makes installing a policy in the limiter and in reputation
	// one step, so two concurrent reconfigs cannot leave each with a
	// different one.
	reconfig sync.Mutex

	mu      sync.Mutex
	pol     *policy
	buckets map[bucketKey]*bucket
	tracked map[limitKind]int // source-scope buckets per kind
	counts  map[countKey]int
	bytes   map[countKey]int64 // kindPendingBytes: see pending_bytes.go
	// holders counts, per class, the sources holding pending bytes, and
	// holdersTotal all of them, for their fair share (pending_bytes.go).
	holders      map[string]int
	holdersTotal int
	// holderUnknown marks the sources holding bytes that were unknown when
	// they began to, and holdersUnknown and holdersUnknownTotal count them,
	// for fair share within a tier.
	holderUnknown       map[countKey]bool
	holdersUnknown      map[string]int
	holdersUnknownTotal int
	// overReleases counts releases of more pending bytes than an account
	// held: each is a bug, logged by the sweep.
	overReleases atomic.Int64
	// capacityClosed holds the TCP connections refused bytes for capacity,
	// with when (pending_bytes.go).
	capacityClosed sync.Map // net.Conn -> time.Time

	// trusted holds connections the broker opened itself and then serves as
	// commands (reverse connects through its own upstream registration). They
	// are not a remote party's traffic and count against nothing.
	trusted sync.Map // net.Conn -> struct{}

	refusals refusalLog

	// rep scores sources by outcome and locks out the ones that keep failing.
	rep *reputation

	// blocks is the blocks known to authorize (trust.go), and asn the per-ASN
	// budgets lockouts have shrunk (tiers.go).
	blocks *trustStore
	asn    asnShrinks

	// activity is what each source has been doing (activity.go).
	activity *activity

	// runDone is closed when run returns, after the last save of the known
	// blocks.
	runDone chan struct{}
}

func newLimiter(l Limits, log *slog.Logger) (*limiter, error) {
	p, err := compilePolicy(l)
	if err != nil {
		return nil, err
	}
	lm := &limiter{
		log:     log,
		pol:     p,
		buckets: map[bucketKey]*bucket{},
		tracked: map[limitKind]int{},
		counts:  map[countKey]int{},
		bytes:   map[countKey]int64{},
		holders: map[string]int{},

		holderUnknown:  map[countKey]bool{},
		runDone:        make(chan struct{}),
		holdersUnknown: map[string]int{},
		blocks:         newTrustStore(log),
	}
	lm.activity = newActivity(p, nil)
	lm.refusals.activity = lm.activity
	lm.refusals.log = log
	lm.rep = newReputation(p, log, &lm.refusals)
	lm.rep.lockedOut = lm.lockedOut
	lm.blocks.describe = lm.describeAddr
	lm.blocks.orgs = lm.rep.orgs.Load
	lm.blocks.setTable(p.asn)
	return lm, nil
}

// setStats sets where the limiter counts refusals and lockouts. It is
// called once, before the limiter is used.
func (l *limiter) setStats(st *brokerStats) {
	l.refusals.stats = st
	l.rep.stats = st
}

// setJournal sets where lockout, trust and admission records go. A nil one
// records nothing.
func (l *limiter) setJournal(j audit.AppRecorder) {
	l.rep.setJournal(j)
	l.blocks.mu.Lock()
	l.blocks.journal = j
	l.blocks.mu.Unlock()
	l.refusals.mu.Lock()
	l.refusals.journal = j
	l.refusals.mu.Unlock()
}

// setPolicy installs a new policy. Buckets restart full; counts of what is
// held (registrations, splices, pending connections) carry over, so a cap
// lowered by a reconfig applies to what already exists.
func (l *limiter) setPolicy(p *policy) {
	l.reconfig.Lock()
	defer l.reconfig.Unlock()
	l.mu.Lock()
	l.pol = p
	l.buckets = map[bucketKey]*bucket{}
	l.tracked = map[limitKind]int{}
	l.mu.Unlock()
	l.activity.setPolicy(p)
	l.rep.setPolicy(p)
	l.blocks.setTable(p.asn)
}

// setTable installs p, a policy that differs from the one in force only in
// its prefix-to-AS table. The rate buckets stay: they are keyed by class, and
// no class's limits changed, so a source whose class changed with the table
// draws on its new class's buckets and every other keeps its own.
func (l *limiter) setTable(p *policy) {
	l.reconfig.Lock()
	defer l.reconfig.Unlock()
	l.mu.Lock()
	l.pol = p
	l.mu.Unlock()
	l.activity.setPolicy(p)
	l.rep.setPolicy(p)
	// The known blocks' ASNs are counted by the new table. Counts held
	// against ASN keys keep the keys they were taken under, and are given
	// back under them.
	l.blocks.setTable(p.asn)
}

func (l *limiter) policy() *policy {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pol
}

// trust exempts conn from every limit until untrust.
func (l *limiter) trust(conn net.Conn)   { l.trusted.Store(conn, struct{}{}) }
func (l *limiter) untrust(conn net.Conn) { l.trusted.Delete(conn) }

// endpointOf describes the peer at the far end of conn.
func (l *limiter) endpointOf(conn net.Conn) endpoint {
	if conn == nil {
		return endpoint{exempt: true}
	}
	if _, ok := l.trusted.Load(conn); ok {
		return endpoint{exempt: true}
	}
	ep := l.endpointFor(conn.RemoteAddr())
	if _, ok := carrier.PipeIDOf(conn); ok {
		ep.noSource = true
	}
	return ep
}

// endpointFor describes the peer at addr.
func (l *limiter) endpointFor(addr net.Addr) endpoint {
	if addr == nil {
		return endpoint{noSource: true}
	}
	return l.endpointForString(addr.String())
}

func (l *limiter) endpointForString(s string) endpoint {
	var a netip.Addr
	if ap, err := netip.ParseAddrPort(s); err == nil {
		a = ap.Addr()
	} else if pa, err := netip.ParseAddr(s); err == nil {
		a = pa
	}
	a = a.Unmap().WithZone("")
	if !a.IsValid() {
		return endpoint{noSource: true}
	}
	if a.IsLoopback() && !l.policy().limits.LimitLoopback {
		return endpoint{addr: a, exempt: true}
	}
	return endpoint{addr: a}
}

// rateFor returns the rate a class sets for kind at scope.
func rateFor(lim *ClassLimits, kind limitKind, scope limitScope) Rate {
	src := scope == scopeSource
	switch kind {
	case kindConnect:
		return pick(src, lim.Connect, lim.ConnectClass)
	case kindRegister:
		return pick(src, lim.Register, lim.RegisterClass)
	case kindRequest:
		return pick(src, lim.Request, lim.RequestClass)
	case kindProxyConnect:
		return pick(src, lim.ProxyConnect, lim.ProxyConnectClass)
	case kindBandwidth:
		return pick(src, lim.Bandwidth, lim.BandwidthClass)
	case kindPipeChurn:
		return pick(src, lim.PipeChurn, Rate{})
	case kindPipeChurnVouched:
		r := lim.PipeChurn
		if !src || !r.Limited() {
			return Rate{}
		}
		return Rate{PerSecond: vouchedChurnFactor * r.PerSecond, Burst: vouchedChurnFactor * r.opBurst()}
	}
	return Rate{}
}

func pick(source bool, perSource, perClass Rate) Rate {
	if source {
		return perSource
	}
	return perClass
}

func totalRate(t *TotalLimits, kind limitKind) Rate {
	switch kind {
	case kindConnect:
		return t.Connect
	case kindRegister:
		return t.Register
	case kindRequest:
		return t.Request
	case kindProxyConnect:
		return t.ProxyConnect
	case kindBandwidth:
		return t.Bandwidth
	}
	return Rate{}
}

// jobRate is what jobs' flows may use of the broker's rate for kind: what is
// set for them and, of the flows opened, at most half of the whole.
func jobRate(t *TotalLimits, kind limitKind) Rate {
	switch kind {
	case kindBandwidth:
		return t.JobBandwidth
	case kindProxyConnect:
		own, whole := t.JobFlow, t.ProxyConnect
		if !whole.Limited() {
			return own
		}
		half := Rate{PerSecond: whole.PerSecond / 2, Burst: max(1, whole.opBurst()/2)}
		if !own.Limited() {
			return half
		}
		return Rate{PerSecond: min(own.PerSecond, half.PerSecond), Burst: min(own.opBurst(), half.Burst)}
	}
	return Rate{}
}

// jobCap is jobRate for the flows held at once.
func jobCap(t *TotalLimits, kind limitKind) int {
	if kind != kindSplices {
		return 0
	}
	own, whole := t.MaxJobFlows, totalCap(t, kind)
	if whole == 0 || own > 0 && own <= whole/2 {
		return own
	}
	return max(1, whole/2)
}

// identityRate and identityCap are the part of jobRate and jobCap that the
// flows of one identity may use.
func identityRate(t *TotalLimits, kind limitKind) Rate {
	r := jobRate(t, kind)
	if kind != kindProxyConnect || t.JobIdentityShare == 0 || !r.Limited() {
		return Rate{}
	}
	return Rate{PerSecond: r.PerSecond * float64(t.JobIdentityShare) / 100,
		Burst: max(1, r.opBurst()*t.JobIdentityShare/100)}
}

func identityCap(t *TotalLimits, kind limitKind) int {
	n := jobCap(t, kind)
	if n == 0 || t.JobIdentityShare == 0 {
		return 0
	}
	return max(1, n*t.JobIdentityShare/100)
}

// bucketsFor returns the buckets an operation of kind by eps draws on,
// creating them as needed. The caller holds l.mu.
func (l *limiter) bucketsFor(kind limitKind, eps []endpoint) []*bucket {
	p := l.pol
	var out []*bucket
	seen := map[bucketKey]bool{}
	add := func(k bucketKey, r Rate) {
		if !r.Limited() || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, l.bucket(k, r))
	}
	anyCounted, job := false, false
	for _, ep := range eps {
		if ep.exempt {
			continue
		}
		anyCounted, job = true, job || ep.job
		c := p.classify(ep.addr)
		if !ep.noSource && ep.addr.IsValid() {
			if r := rateFor(&c.lim, kind, scopeSource); r.Limited() {
				add(l.sourceBucketKey(kind, c, ep), r)
			}
		}
		add(bucketKey{kind: kind, scope: scopeClass, class: c.name, job: ep.job}, rateFor(&c.lim, kind, scopeClass))
		if ep.identity != "" {
			add(bucketKey{kind: kind, scope: scopeIdentity, source: ep.identity, job: true}, identityRate(&p.limits.Total, kind))
		}
	}
	if job {
		add(bucketKey{kind: kind, scope: scopeJobs}, jobRate(&p.limits.Total, kind))
	}
	if anyCounted {
		add(bucketKey{kind: kind, scope: scopeTotal}, totalRate(&p.limits.Total, kind))
	}
	return out
}

// sourceBucketKey keys a per-source bucket, folding sources beyond
// MaxTrackedSources into one overflow bucket per class.
func (l *limiter) sourceBucketKey(kind limitKind, c *compiledClass, ep endpoint) bucketKey {
	k := bucketKey{kind: kind, scope: scopeSource, class: c.name, source: sourceKey(c, ep.addr), job: ep.job}
	if _, ok := l.buckets[k]; ok {
		return k
	}
	maxTracked := l.pol.limits.MaxTrackedSources
	if maxTracked <= 0 {
		maxTracked = DefaultMaxTrackedSources
	}
	if l.tracked[kind] >= maxTracked {
		k.source = overflowSource
	}
	return k
}

func (l *limiter) bucket(k bucketKey, r Rate) *bucket {
	if b, ok := l.buckets[k]; ok {
		return b
	}
	burst := r.opBurst()
	if k.kind == kindBandwidth {
		burst = r.byteBurst()
	}
	b := &bucket{lim: rate.NewLimiter(rate.Limit(r.PerSecond), burst), rate: r, key: k}
	l.buckets[k] = b
	if k.scope == scopeSource {
		l.tracked[k.kind]++
	}
	return b
}

// take admits one operation of kind by eps, queueing up to maxWait for a
// token. It returns a *LimitError when the operation would have to wait
// longer, or ctx's error if ctx ends while it waits.
func (l *limiter) take(ctx context.Context, kind limitKind, maxWait time.Duration, eps ...endpoint) error {
	l.mu.Lock()
	bs := l.bucketsFor(kind, eps)
	l.mu.Unlock()
	if len(bs) == 0 {
		return nil
	}
	now := time.Now()
	rs := make([]*rate.Reservation, 0, len(bs))
	cancelAll := func() {
		for _, r := range rs {
			r.CancelAt(now)
		}
	}
	var delay time.Duration
	var worst *bucket
	for _, b := range bs {
		r := b.lim.ReserveN(now, 1)
		if !r.OK() {
			// More than the bucket's burst: it never admits this at once.
			// Come back when one operation's worth has refilled.
			cancelAll()
			e := l.refuse(kind, b, eps)
			if b.rate.Limited() {
				e.Wait = time.Duration(float64(time.Second) / b.rate.PerSecond)
				e.spreadOn, e.refusedAt = b, now
			}
			return e
		}
		rs = append(rs, r)
		if d := r.DelayFrom(now); d > delay || worst == nil {
			delay, worst = max(d, delay), b
		}
	}
	if delay > maxWait {
		cancelAll()
		e := l.refuse(kind, worst, eps)
		e.Wait = delay
		e.spreadOn, e.refusedAt = worst, now
		return e
	}
	if delay <= 0 {
		return nil
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		cancelAll()
		return ctx.Err()
	}
}

// putBack returns the token of a take by eps that turned out to be another's to
// pay. Giving a full bucket one more changes nothing.
func (l *limiter) putBack(kind limitKind, eps ...endpoint) {
	l.mu.Lock()
	bs := l.bucketsFor(kind, eps)
	l.mu.Unlock()
	now := time.Now()
	for _, b := range bs {
		b.lim.ReserveN(now, -1)
	}
}

func (l *limiter) refuse(kind limitKind, b *bucket, eps []endpoint) *LimitError {
	e := &LimitError{
		What:   string(kind),
		Scope:  b.key.scope.String(),
		Class:  b.key.class,
		Source: b.key.source,
		Limit:  fmt.Sprintf("%g/s burst %d", b.rate.PerSecond, b.lim.Burst()),
	}
	if e.Source == "" {
		e.Source = firstSource(eps)
	}
	l.refusals.note(e)
	return e
}

func firstSource(eps []endpoint) string {
	for _, ep := range eps {
		if !ep.exempt && ep.addr.IsValid() {
			return ep.addr.String()
		}
	}
	return ""
}

// capFor returns a class's cap on kind at scope.
func capFor(lim *ClassLimits, kind limitKind, scope limitScope) int {
	switch kind {
	case kindPending:
		if scope == scopeSource {
			return lim.MaxPending
		}
		return lim.MaxPendingClass
	case kindPendingPipes:
		if scope == scopeSource {
			return lim.MaxPendingPipes
		}
	case kindRegistrations:
		if scope == scopeSource {
			return lim.MaxRegistrations
		}
		return lim.MaxRegistrationsClass
	case kindSplices:
		if scope == scopeSource {
			return lim.MaxSplices
		}
		return lim.MaxSplicesClass
	}
	return 0
}

func totalCap(t *TotalLimits, kind limitKind) int {
	switch kind {
	case kindRegistrations:
		return t.MaxRegistrations
	case kindSplices:
		return t.MaxSplices
	}
	return 0
}

// acquire takes one of kind for eps against every cap that applies, or
// refuses with a *LimitError. Everything held is counted whether or not a
// cap is set, so a cap added by a reconfig sees what already exists. The
// returned release is safe to call more than once.
//
// A pending connection or pipe also counts toward its class's unknown tier,
// if its block is not known, and toward its ASN key's budget (tiers.go).
func (l *limiter) acquire(kind limitKind, eps ...endpoint) (func(), error) {
	now := l.now()
	l.mu.Lock()
	p := l.pol
	type held struct {
		key countKey
		cap int
	}
	var keys []held
	seen := map[countKey]bool{}
	add := func(k countKey, c int) {
		if seen[k] {
			return
		}
		seen[k] = true
		keys = append(keys, held{k, c})
	}
	// The checks for the unknown tier's slice of a class's pending cap, and
	// for an unknown source's ASN budget.
	var prio []pendingPriority
	anyCounted, job := false, false
	for _, ep := range eps {
		if ep.exempt {
			continue
		}
		anyCounted, job = true, job || ep.job
		if ep.identity != "" {
			add(countKey{kind: kind, scope: scopeIdentity, source: ep.identity, job: true}, identityCap(&p.limits.Total, kind))
		}
		c := p.classify(ep.addr)
		if !ep.noSource && ep.addr.IsValid() {
			add(countKey{kind: kind, scope: scopeSource, class: c.name, source: sourceKey(c, ep.addr), job: ep.job},
				capFor(&c.lim, kind, scopeSource))
		}
		switch {
		case kind == kindPending && ep.noSource:
			// A stream over a carrier pipe: its pipe holds the source's
			// pending place while it is not authorized, and once it is the
			// stream is authorized traffic, bounded by cedar's own limit.
		case kind == kindPending, !kind.perSourceOnly():
			// TCP pending connections count against MaxPendingClass too;
			// pending pipes are bounded broker-wide by the carrier's own
			// limit on pipes not yet authorized.
			classKey := countKey{kind: kind, scope: scopeClass, class: c.name, job: ep.job}
			add(classKey, capFor(&c.lim, kind, scopeClass))
			if kind == kindPending && ep.addr.IsValid() {
				pr := l.pendingPriorityFor(p, c, ep, classKey, now)
				for _, k := range pr.counted() {
					add(k, 0)
				}
				prio = append(prio, pr)
			}
		}
	}
	if job {
		add(countKey{kind: kind, scope: scopeJobs}, jobCap(&p.limits.Total, kind))
	}
	if anyCounted && !kind.perSourceOnly() {
		add(countKey{kind: kind, scope: scopeTotal}, totalCap(&p.limits.Total, kind))
	}
	for _, h := range keys {
		if h.cap > 0 && l.counts[h.key] >= h.cap {
			l.mu.Unlock()
			e := &LimitError{
				What:   string(kind),
				Scope:  h.key.scope.String(),
				Class:  h.key.class,
				Source: h.key.source,
				Limit:  fmt.Sprintf("%d at once", h.cap),
				AtCap:  true,
			}
			if e.Source == "" {
				e.Source = firstSource(eps)
			}
			l.refusals.note(e)
			return func() {}, e
		}
	}
	if e := l.pendingPriorityRefusalLocked(p, prio); e != nil {
		l.mu.Unlock()
		l.refusals.note(e)
		return func() {}, e
	}
	for _, h := range keys {
		l.counts[h.key]++
	}
	l.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			for _, h := range keys {
				if n := l.counts[h.key] - 1; n > 0 {
					l.counts[h.key] = n
				} else {
					delete(l.counts, h.key)
				}
			}
		})
	}, nil
}

// admitConn is the cedar server's AdmitConnection: it refuses a locked-out
// source, and bounds how often a source may connect and how many of its
// connections may be mid-handshake. A stream over a carrier pipe whose peer
// is not yet authorized is also refused while the address the pipe was
// opened from is locked out, and the pipe is closed.
func (l *limiter) admitConn(conn net.Conn) (func(), error) {
	ep := l.endpointOf(conn)
	if ep.exempt {
		return nil, nil
	}
	if t := pipeTicketOf(conn); t != nil && !t.isAuthorized() && !t.ep.exempt {
		if err := l.rep.admit(t.ep); err != nil {
			if pipe, ok := carrier.PipeOf(conn); ok {
				// Closing a WebSocket waits on its close handshake; this is
				// the accept path, which must not.
				go func() { _ = pipe.Close() }()
			}
			return nil, err
		}
	}
	return l.admitEndpoint(ep)
}

// admitEndpoint admits one connection, or carrier pipe, from ep: it refuses a
// locked-out source, then admits it to capacity (admitCapacity). The returned
// release gives back the pending place.
func (l *limiter) admitEndpoint(ep endpoint) (func(), error) {
	if ep.exempt {
		return func() {}, nil
	}
	if err := l.rep.admit(ep); err != nil {
		return nil, err
	}
	return l.admitCapacity(ep, true)
}

// admitCapacity is admitEndpoint after the lockout check: it refuses while
// the source, its class or the broker holds too many bytes for what is
// pending, then takes the source's pending place, then a connect token.
// perSource false is a carrier pipe: it takes a place among the source's
// pending pipes (MaxPendingPipes) rather than its pending connections (and
// the class's), and its connect token comes from the class's and the
// broker's buckets only. A pipe is one inside broker, and a site of
// thousands behind one address reconnects all of them at once after a
// broker restart; what bounds one source's pipes instead is its pending
// pipes, its pipe churn (ClassLimits.PipeChurn) and its pending bytes.
func (l *limiter) admitCapacity(ep endpoint, perSource bool) (func(), error) {
	if ep.exempt {
		return func() {}, nil
	}
	if le := l.pendingBytesRefusal(ep); le != nil {
		l.refusals.note(le)
		return nil, le
	}
	pending := kindPending
	if !perSource {
		pending = kindPendingPipes
	}
	release, err := l.acquire(pending, ep)
	if err != nil {
		var le *LimitError
		if errors.As(err, &le) {
			switch le.Scope {
			case scopeSource.String():
				l.rep.pendingCapHit(ep)
			case scopeClass.String():
				l.rep.classPendingCapHit(le.Class)
			}
		}
		return nil, err
	}
	connect := ep
	if !perSource {
		connect.noSource = true // the class's and the broker's buckets only
	}
	if err := l.take(context.Background(), kindConnect, 0, connect); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// vouchedChurnFactor is how many times the pipe churn's rate and burst a
// source a real identity vouches for gets.
const vouchedChurnFactor = 4

// churnKind is the pipe-churn bucket ep's source draws on now: the larger
// one while a real identity vouches for it (reputation.realVouched).
func (l *limiter) churnKind(ep endpoint) limitKind {
	if l.rep.realVouched(ep) {
		return kindPipeChurnVouched
	}
	return kindPipeChurn
}

// pipeChurnRoom refuses a new carrier pipe from ep's source while the
// source's pipe-churn bucket holds less than one token. It spends nothing: a
// pipe spends its token only if it closes before it is authorized
// (spendPipeChurn).
func (l *limiter) pipeChurnRoom(ep endpoint) error {
	if ep.exempt || !ep.addr.IsValid() {
		return nil
	}
	kind := l.churnKind(ep)
	eps := []endpoint{ep}
	l.mu.Lock()
	bs := l.bucketsFor(kind, eps)
	l.mu.Unlock()
	now := time.Now()
	for _, b := range bs {
		if tokens := b.lim.TokensAt(now); tokens < 1 {
			e := l.refuse(kind, b, eps)
			e.Wait = time.Duration((1 - tokens) / b.rate.PerSecond * float64(time.Second))
			e.spreadOn, e.refusedAt = b, now
			return e
		}
	}
	return nil
}

// spendPipeChurn spends a token of ep's source's pipe churn for a pipe that
// closed soon after it was established, before it was authorized. A pipe
// the broker closed by its own deadline (brokerClosed) spends nothing while
// the broker may be the slow one (reputation.brokerCrowded); a pipe its
// peer closed always spends. The bucket may go below empty, so that pipes
// established together and closed together all pay, but no further than
// one burst below: a source then waits at most (burst+1)/rate for the
// bucket to admit again.
func (l *limiter) spendPipeChurn(ep endpoint, brokerClosed bool) {
	if ep.exempt || !ep.addr.IsValid() || (brokerClosed && l.rep.brokerCrowded(ep)) {
		return
	}
	l.mu.Lock()
	bs := l.bucketsFor(l.churnKind(ep), []endpoint{ep})
	l.mu.Unlock()
	now := time.Now()
	for _, b := range bs {
		if b.lim.TokensAt(now)-1 >= -float64(b.lim.Burst()) {
			b.lim.ReserveN(now, 1)
		}
	}
}

// scoreEndpointOf is who a CEDAR outcome on conn is scored against: conn's
// own peer, except for a stream over a carrier pipe whose peer is not yet
// authorized, which is scored against the address the pipe was opened from.
func (l *limiter) scoreEndpointOf(conn net.Conn) endpoint {
	if t := pipeTicketOf(conn); t != nil && !t.isAuthorized() {
		return t.ep
	}
	return l.endpointOf(conn)
}

// bandwidthFor returns the bandwidth buckets a splice between eps draws on,
// plus a fresh per-splice bucket when the classes set one (the strictest of
// the two ends' per-splice rates).
func (l *limiter) bandwidthFor(eps ...endpoint) []*rate.Limiter {
	l.mu.Lock()
	bs := l.bucketsFor(kindBandwidth, eps)
	p := l.pol
	l.mu.Unlock()
	out := make([]*rate.Limiter, 0, len(bs)+1)
	for _, b := range bs {
		out = append(out, b.lim)
	}
	var splice Rate
	for _, ep := range eps {
		if ep.exempt {
			continue
		}
		r := p.classify(ep.addr).lim.BandwidthSplice
		if r.Limited() && (!splice.Limited() || r.PerSecond < splice.PerSecond) {
			splice = r
		}
	}
	if splice.Limited() {
		out = append(out, rate.NewLimiter(rate.Limit(splice.PerSecond), splice.byteBurst()))
	}
	return out
}

// targetLimits are the limits on one registered daemon.
type targetLimits struct {
	request    *rate.Limiter // nil: unlimited
	message    *rate.Limiter // nil: unlimited
	maxPending int
	class      string
	reqRate    Rate
}

func (l *limiter) targetLimitsFor(ep endpoint) *targetLimits {
	if ep.exempt {
		return &targetLimits{}
	}
	c := l.policy().classify(ep.addr)
	tl := &targetLimits{maxPending: c.lim.TargetMaxPendingRequests, class: c.name, reqRate: c.lim.TargetRequest}
	if r := c.lim.TargetRequest; r.Limited() {
		tl.request = rate.NewLimiter(rate.Limit(r.PerSecond), r.opBurst())
	}
	if r := c.lim.TargetMessage; r.Limited() {
		tl.message = rate.NewLimiter(rate.Limit(r.PerSecond), r.opBurst())
	}
	return tl
}

// takeTargetRequest admits one request to a registered daemon, queueing up to
// maxWait.
func (l *limiter) takeTargetRequest(ctx context.Context, tl *targetLimits, ccbid uint64, maxWait time.Duration) error {
	if tl == nil || tl.request == nil {
		return nil
	}
	now := time.Now()
	r := tl.request.ReserveN(now, 1)
	d := r.DelayFrom(now)
	if !r.OK() || d > maxWait {
		r.CancelAt(now)
		e := &LimitError{
			What:   "request",
			Scope:  "per-target",
			Class:  tl.class,
			Source: fmt.Sprintf("ccbid %d", ccbid),
			Limit:  fmt.Sprintf("%g/s burst %d", tl.reqRate.PerSecond, tl.request.Burst()),
		}
		l.refusals.note(e)
		return e
	}
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		r.CancelAt(now)
		return ctx.Err()
	}
}

// sweep drops per-source and per-identity buckets that have refilled: a full bucket behaves
// exactly like a new one, so forgetting it changes nothing but memory.
func (l *limiter) sweep(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		if k.scope != scopeSource && k.scope != scopeIdentity {
			continue
		}
		if b.lim.TokensAt(now) >= float64(b.lim.Burst()) {
			delete(l.buckets, k)
			if k.scope == scopeSource {
				l.tracked[k.kind]--
			}
		}
	}
}

// run sweeps buckets and summarises refusals until ctx ends.
func (l *limiter) run(ctx context.Context, every time.Duration) {
	defer close(l.runDone)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			// Keep what was learned since the last save.
			l.blocks.saveIfDue(l.blocks.now(), true)
			return
		case now := <-t.C:
			l.sweep(now)
			l.rep.sweep(now)
			l.blocks.sweep().run()
			l.noteOverReleases()
			l.sweepCapacityClosed(now)
			l.refusals.flush()
			l.refusals.flushPriority(now)
		}
	}
}

// refusalLog keeps refusals from flooding the log. The first refusal of a
// kind in a class is logged as it happens; the rest are counted and
// summarised, with the busiest sources, on each flush.
type refusalLog struct {
	log   *slog.Logger
	stats *brokerStats // counts the refusals that are not lockouts
	// activity counts them all, against the source refused.
	activity *activity
	mu       sync.Mutex
	agg      map[string]*refusalAgg
	// prio summarises the refusals by the tiers and the ASN budgets for the
	// journal (tiers.go).
	prio    map[string]*priorityAgg
	journal audit.AppRecorder
}

type refusalAgg struct {
	first   *LimitError
	count   int
	sources map[string]int
}

// maxSummarisedSources bounds the per-source tally kept between flushes.
const maxSummarisedSources = 256

func (r *refusalLog) note(e *LimitError) {
	if e.Scope != scopeLockedOut {
		r.stats.inc(statLimitRefusals)
	}
	r.activity.refused(e)
	r.notePriority(e)
	if r.log == nil {
		return
	}
	key := e.What + "|" + e.Scope + "|" + e.Class + "|" + e.Track
	r.mu.Lock()
	if r.agg == nil {
		r.agg = map[string]*refusalAgg{}
	}
	a, ok := r.agg[key]
	if !ok {
		a = &refusalAgg{first: e, sources: map[string]int{}}
		r.agg[key] = a
	}
	a.count++
	if _, tracked := a.sources[e.Source]; tracked || len(a.sources) < maxSummarisedSources {
		a.sources[e.Source]++
	}
	r.mu.Unlock()
	if !ok {
		r.log.Warn("rate limit refusing", "what", e.What, "scope", e.Scope, "class", e.Class, "track", e.Track,
			"source", e.Source, "limit", e.Limit, "note", "further refusals are summarised periodically")
	}
}

func (r *refusalLog) flush() {
	r.mu.Lock()
	agg := r.agg
	r.agg = nil
	r.mu.Unlock()
	for _, a := range agg {
		if a.count <= 1 {
			continue
		}
		type sc struct {
			s string
			n int
		}
		var top []sc
		for s, n := range a.sources {
			top = append(top, sc{s, n})
		}
		sort.Slice(top, func(i, j int) bool { return top[i].n > top[j].n || (top[i].n == top[j].n && top[i].s < top[j].s) })
		var parts []string
		for i, t := range top {
			if i == 5 {
				break
			}
			parts = append(parts, fmt.Sprintf("%s=%d", t.s, t.n))
		}
		r.log.Warn("rate limit refusals", "what", a.first.What, "scope", a.first.Scope, "class", a.first.Class,
			"track", a.first.Track, "limit", a.first.Limit, "refused", a.count, "sources", len(a.sources),
			"top", strings.Join(parts, " "))
	}
}

// throttledReader paces reads from r through every limiter in lims. A read
// is capped at chunk bytes, no more than the smallest bucket, so WaitN can
// always be satisfied.
type throttledReader struct {
	ctx   context.Context
	r     io.Reader
	lims  []*rate.Limiter
	chunk int
}

func newThrottledReader(ctx context.Context, r io.Reader, lims []*rate.Limiter) io.Reader {
	if len(lims) == 0 {
		return r
	}
	chunk := 32 << 10
	for _, l := range lims {
		chunk = min(chunk, l.Burst())
	}
	return &throttledReader{ctx: ctx, r: r, lims: lims, chunk: max(chunk, 1)}
}

func (t *throttledReader) Read(p []byte) (int, error) {
	if len(p) > t.chunk {
		p = p[:t.chunk]
	}
	n, err := t.r.Read(p)
	if n > 0 {
		for _, l := range t.lims {
			if werr := l.WaitN(t.ctx, n); werr != nil {
				// The bytes are already read; hand them on and stop.
				return n, werr
			}
		}
	}
	return n, err
}
