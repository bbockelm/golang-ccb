package ccbserver

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/htcondor/cedar/audit"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// The pending knobs parse, with size suffixes, per class and broker-wide.
func TestPendingKnobs(t *testing.T) {
	got, err := LimitsFromConfig(mapConfig(map[string]string{
		"CCB_LIMIT_MAX_PENDING_CLASS":              "7",
		"CCB_LIMIT_MAX_PENDING_BYTES":              "1M",
		"CCB_LIMIT_MAX_PENDING_BYTES_CLASS":        "4MiB",
		"CCB_LIMIT_MAX_PENDING_BYTES_TOTAL":        "10M",
		"CCB_LIMIT_CLASSES":                        "campus",
		"CCB_LIMIT_CAMPUS_NETWORKS":                "192.0.2.0/24",
		"CCB_LIMIT_CAMPUS_MAX_PENDING_BYTES":       "0",
		"CCB_LIMIT_CAMPUS_MAX_PENDING_BYTES_CLASS": "512K",
	}))
	if err != nil {
		t.Fatal(err)
	}
	d, c := got.Default, got.Classes[0].Limits
	if d.MaxPendingClass != 7 || d.MaxPendingBytes != 1<<20 || d.MaxPendingBytesClass != 4<<20 {
		t.Errorf("default class: pending/class %d, bytes %d, bytes/class %d", d.MaxPendingClass, d.MaxPendingBytes, d.MaxPendingBytesClass)
	}
	if got.Total.MaxPendingBytes != 10<<20 {
		t.Errorf("total bytes %d", got.Total.MaxPendingBytes)
	}
	if c.MaxPendingClass != 7 || c.MaxPendingBytes != 0 || c.MaxPendingBytesClass != 512<<10 {
		t.Errorf("campus: pending/class %d, bytes %d, bytes/class %d", c.MaxPendingClass, c.MaxPendingBytes, c.MaxPendingBytesClass)
	}
	for _, k := range []string{"CCB_LIMIT_MAX_PENDING_BYTES", "CCB_LIMIT_MAX_PENDING_BYTES_TOTAL"} {
		if _, err := LimitsFromConfig(mapConfig(map[string]string{k: "lots"})); err == nil {
			t.Errorf("%s = lots was accepted", k)
		}
	}
	for _, k := range classSizeKnobs {
		l, err := LimitsFromConfig(mapConfig(map[string]string{k.name: "7K"}))
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		if n := *k.field(&l.Default); n != 7<<10 {
			t.Errorf("%s set %d", k.name, n)
		}
	}
	def := DefaultLimits()
	if def.Default.MaxPendingClass != DefaultMaxPendingClass || def.Default.MaxPendingBytes != DefaultMaxPendingBytes ||
		def.Default.MaxPendingBytesClass != DefaultMaxPendingBytesClass || def.Total.MaxPendingBytes != DefaultMaxPendingBytesTotal {
		t.Errorf("DefaultLimits does not carry the pending defaults: %+v %+v", def.Default, def.Total)
	}
}

// pendingClassLimits puts 192.0.2.0/24 in class NAT, whose sources share a
// class-wide pending cap of 3, at most 2 each.
func pendingClassLimits() Limits {
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPending = 2
	nat := l.Default
	nat.MaxPendingClass = 3
	l.Classes = []NetworkClass{{Name: "NAT", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Limits: nat}}
	return l
}

// Many sources in one class cannot together hold more than the class's
// pending cap; other classes are unaffected, and the refusal scores
// nothing.
func TestMaxPendingClass(t *testing.T) {
	lm, _, _ := newRepLimiter(t, pendingClassLimits())
	admit := func(ip string) (func(), error) { return lm.admitEndpoint(ep(ip)) }
	var releases []func()
	for _, ip := range []string{"192.0.2.1", "192.0.2.1", "192.0.2.2"} {
		r, err := admit(ip)
		if err != nil {
			t.Fatalf("admitting %s under the caps: %v", ip, err)
		}
		releases = append(releases, r)
	}
	_, err := admit("192.0.2.3")
	var le *LimitError
	if !errors.As(err, &le) || le.Scope != scopeClass.String() || le.Class != "NAT" || !le.Busy() {
		t.Fatalf("a fourth pending connection in a class capped at 3: %v, want a per-class refusal", err)
	}
	if r, err := admit("198.51.100.1"); err != nil {
		t.Fatalf("a source in another class was refused: %v", err)
	} else {
		r()
	}
	releases[0]()
	r, err := admit("192.0.2.3")
	if err != nil {
		t.Fatalf("refused after a place in the class was freed: %v", err)
	}
	r()
	if lv := repLevel(lm, "192.0.2.3", trackProbe); lv != 0 {
		t.Fatalf("a refusal at the class cap scored %v", lv)
	}
}

// For a minute after a class hits its pending cap, handshakes from its
// sources cut off part-way do not score; ones that sent nothing do.
func TestClassPendingCapHitSuppressesSaturable(t *testing.T) {
	lm, _, _ := newRepLimiter(t, pendingClassLimits())
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		if _, err := lm.admitEndpoint(ep(ip)); err != nil {
			t.Fatal(err)
		}
	}
	stalled := penalty{track: trackProbe, reason: reasonStalled, weight: 1, saturable: true}
	silent := penalty{track: trackProbe, reason: reasonSilent, weight: 2}
	lm.rep.score(ep("192.0.2.8"), stalled)
	if r := classReasons(lm, "NAT", "192.0.2.8"); r[reasonStalled] != 1 {
		t.Fatalf("before the class was crowded, scored %v", r)
	}
	if _, err := lm.admitEndpoint(ep("192.0.2.4")); err == nil {
		t.Fatal("admitted past the class cap")
	}
	lm.rep.score(ep("192.0.2.9"), stalled)
	lm.rep.score(ep("192.0.2.9"), silent)
	if r := classReasons(lm, "NAT", "192.0.2.9"); r[reasonStalled] != 0 || r[reasonSilent] != 1 {
		t.Fatalf("scored %v; want only the silent connection while the class is crowded", r)
	}
}

func classReasons(lm *limiter, class, ip string) map[string]int {
	lm.rep.mu.Lock()
	defer lm.rep.mu.Unlock()
	st := lm.rep.sources[srcKey{class, ip}]
	if st == nil {
		return nil
	}
	out := map[string]int{}
	for k, v := range st.tracks[trackProbe].reasons {
		out[k] = v
	}
	return out
}

// mib is a byte count in MiB, for an account.
const mib = 1 << 20

// byteLimits caps pending bytes at 100 MiB per source, 250 MiB for the
// default class and 400 MiB broker-wide; class OTHER (203.0.113.0/24) has its
// own class cap of 1000 MiB.
func byteLimits() Limits {
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPendingBytes = 100 * mib
	l.Default.MaxPendingBytesClass = 250 * mib
	l.Total.MaxPendingBytes = 400 * mib
	other := l.Default
	other.MaxPendingBytesClass = 1000 * mib
	l.Classes = []NetworkClass{{Name: "OTHER", Networks: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, Limits: other}}
	return l
}

func bytesHeld(lm *limiter, scope limitScope, class, source string) int64 {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	return lm.bytes[countKey{kind: kindPendingBytes, scope: scope, class: class, source: source}]
}

func mustReserve(t *testing.T, a *byteAccount, n int) {
	t.Helper()
	if err := a.Reserve(n); err != nil {
		t.Fatalf("reserving %d: %v", n, err)
	}
}

func refusedAt(t *testing.T, err error, scope limitScope, busy bool) {
	t.Helper()
	var le *LimitError
	if !errors.As(err, &le) || le.What != string(kindPendingBytes) || le.Scope != scope.String() || wscarrier.Busy(err) != busy {
		t.Fatalf("got %v, want a %s pending-bytes refusal with busy = %v", err, scope, busy)
	}
}

// An account counts against its source, its class and the broker. Past its
// source's cap it is refused, not busy, and the source is scored -- once, and
// only for an account that itself holds bytes; past the class's or the
// broker's cap it is refused as busy and nothing scores. A release of more
// than an account holds is counted as the bug it is, and close returns
// everything and stops counting.
func TestByteAccountCaps(t *testing.T) {
	lm, j, _ := newRepLimiter(t, byteLimits())
	a1 := lm.newByteAccount(ep("198.51.100.1"), carrierDetail)
	mustReserve(t, a1, 60*mib)
	bystander := lm.newByteAccount(ep("198.51.100.1"), carrierDetail)
	refusedAt(t, bystander.Reserve(50*mib), scopeSource, false)
	if lv := repLevel(lm, "198.51.100.1", trackProbe); lv != 0 {
		t.Fatalf("an account holding nothing, refused at its source's cap, scored %v", lv)
	}
	refusedAt(t, a1.Reserve(50*mib), scopeSource, false)
	refusedAt(t, a1.Reserve(50*mib), scopeSource, false)
	if r := repReasons(lm, "198.51.100.1", trackProbe); r[reasonByteCap] != 1 {
		t.Fatalf("scored %v; want byte_cap once for the account", r)
	}
	if lv := repLevel(lm, "198.51.100.1", trackProbe); lv < float64(byteCapPenalty.weight)-0.1 || lv > float64(byteCapPenalty.weight) {
		t.Fatalf("probe score %v, want %d", lv, byteCapPenalty.weight)
	}
	if got := bytesHeld(lm, scopeSource, defaultClassName, "198.51.100.1"); got != 60*mib {
		t.Fatalf("source holds %d after refusals, want 60 MiB", got)
	}

	a2 := lm.newByteAccount(ep("198.51.100.2"), "")
	mustReserve(t, a2, 100*mib)
	a3 := lm.newByteAccount(ep("198.51.100.3"), "")
	refusedAt(t, a3.Reserve(100*mib), scopeClass, true) // 260 MiB in a class capped at 250
	if lv := repLevel(lm, "198.51.100.3", trackProbe); lv != 0 {
		t.Fatalf("a refusal at the class cap scored %v", lv)
	}

	// Class OTHER has room; the broker (340 + 90 > 400) does not.
	a4 := lm.newByteAccount(ep("203.0.113.1"), "")
	mustReserve(t, a4, 90*mib)
	a5 := lm.newByteAccount(ep("203.0.113.2"), "")
	mustReserve(t, a5, 90*mib)
	refusedAt(t, lm.newByteAccount(ep("203.0.113.3"), "").Reserve(90*mib), scopeTotal, true)

	a1.Release(1000 * mib)
	if got := bytesHeld(lm, scopeSource, defaultClassName, "198.51.100.1"); got != 0 {
		t.Fatalf("source holds %d after releasing more than it held", got)
	}
	if got := bytesHeld(lm, scopeTotal, "", ""); got != 280*mib {
		t.Fatalf("broker holds %d, want 280 MiB: a release past what an account holds took from others", got)
	}
	if n := lm.overReleases.Load(); n != 1 {
		t.Fatalf("%d over-releases counted, want 1", n)
	}
	a2.close()
	a2.close()
	if err := a2.Reserve(1 << 30); err != nil {
		t.Fatalf("a closed account refused: %v", err)
	}
	a2.Release(1 << 30)
	if n := lm.overReleases.Load(); n != 1 {
		t.Fatalf("a release to a closed account was counted as an over-release")
	}
	a4.close()
	a5.close()
	if got := bytesHeld(lm, scopeTotal, "", ""); got != 0 {
		t.Fatalf("broker holds %d after every account closed or released", got)
	}
	lm.mu.Lock()
	holders, total := len(lm.holders), lm.holdersTotal
	lm.mu.Unlock()
	if holders != 0 || total != 0 {
		t.Fatalf("%d classes and %d sources still counted as holding bytes", holders, total)
	}
	if len(j.of(recordLockoutStart)) != 0 {
		t.Fatal("a lockout started")
	}
}

// Enough byte_cap refusals lock a source out, and the journal names the
// reason as for any other.
func TestByteCapLocksOut(t *testing.T) {
	lm, j, _ := newRepLimiter(t, byteLimits())
	// One more than the burst needs: the score drains a little between.
	refusals := 0
	for range DefaultProbeLockout.PenaltyBurst/byteCapPenalty.weight + 1 {
		if lm.rep.lockoutCount() > 0 {
			break
		}
		a := lm.newByteAccount(ep("198.51.100.1"), carrierDetail)
		mustReserve(t, a, 50*mib)
		if err := a.Reserve(51 * mib); err == nil {
			t.Fatal("over the source cap was not refused")
		}
		a.close()
		refusals++
	}
	starts := j.of(recordLockoutStart)
	if len(starts) != 1 {
		t.Fatalf("%d lockouts started, want 1", len(starts))
	}
	reasons, _ := starts[0].Details["Reasons"].(map[string]any)
	if reasons[reasonByteCap] != refusals {
		t.Fatalf("lockout reasons %v, want byte_cap", reasons)
	}
	fp, _ := starts[0].Details["Fingerprints"].(map[string]any)
	if fp[carrierDetail] == nil {
		t.Fatalf("lockout fingerprints %v, want carrier", fp)
	}
}

func admitOK(t *testing.T, lm *limiter, ip string) {
	t.Helper()
	r, err := lm.admitEndpoint(ep(ip))
	if err != nil {
		t.Fatalf("admitting %s: %v", ip, err)
	}
	r()
}

func refusedAdmission(t *testing.T, lm *limiter, ip string, scope limitScope) {
	t.Helper()
	_, err := lm.admitEndpoint(ep(ip))
	refusedAt(t, err, scope, true)
	if lv := repLevel(lm, ip, trackProbe); lv != 0 {
		t.Fatalf("the refusal of %s scored %v", ip, lv)
	}
}

// A new connection or pipe is refused while its source holds its whole byte
// cap, and, from seven eighths of the class's or the broker's cap, while the
// source holds more than its fair share (twice it if vouched for), or more
// than 1 MiB with the cap fifteen sixteenths full. A source holding nothing
// is admitted. Every refusal is busy and scores nothing.
func TestPendingBytesAdmission(t *testing.T) {
	lm, _, _ := newRepLimiter(t, byteLimits())
	a1 := lm.newByteAccount(ep("198.51.100.1"), "")
	mustReserve(t, a1, 99*mib)
	admitOK(t, lm, "198.51.100.1")
	mustReserve(t, a1, 1*mib)
	refusedAdmission(t, lm, "198.51.100.1", scopeSource)
	admitOK(t, lm, "198.51.100.2")

	// The class (250 MiB) past seven eighths (218.75 MiB). Three sources
	// hold bytes: a fair share is 250/4 MiB for each, 250/5 for a newcomer.
	a1.Release(1 * mib) // 99 MiB: under its own cap, over its share
	a2 := lm.newByteAccount(ep("198.51.100.2"), "")
	mustReserve(t, a2, 100*mib)
	a3 := lm.newByteAccount(ep("198.51.100.3"), "")
	mustReserve(t, a3, 19*mib) // 218 MiB
	mustReserve(t, a3, 2*mib)  // 220 MiB: past it, within its share
	refusedAdmission(t, lm, "198.51.100.1", scopeClass)
	admitOK(t, lm, "198.51.100.3") // 21 MiB: within its share
	admitOK(t, lm, "198.51.100.4") // nothing
	vouch := lm.rep.registered(ep("198.51.100.1"))
	admitOK(t, lm, "198.51.100.1") // vouched for: twice its share
	vouch()

	// Fifteen sixteenths (234.375 MiB) are kept for sources holding little.
	mustReserve(t, a3, 14*mib) // 234 MiB
	refusedAt(t, a3.Reserve(1*mib), scopeClass, true)
	mustReserve(t, lm.newByteAccount(ep("198.51.100.5"), ""), 1*mib) // 235 MiB
	refusedAdmission(t, lm, "198.51.100.3", scopeClass)
	admitOK(t, lm, "198.51.100.6")

	// The broker: 235 MiB in the default class, then class OTHER.
	a4 := lm.newByteAccount(ep("203.0.113.1"), "")
	mustReserve(t, a4, 99*mib) // 334 MiB
	a5 := lm.newByteAccount(ep("203.0.113.2"), "")
	mustReserve(t, a5, 16*mib) // 350 MiB: seven eighths
	mustReserve(t, a5, 1*mib)  // past it, within its share
	refusedAdmission(t, lm, "203.0.113.1", scopeTotal)
	admitOK(t, lm, "203.0.113.9")

	a1.close()
	a4.close()
	admitOK(t, lm, "203.0.113.1")
}

// Past seven eighths of a cap, a source over its fair share is refused more
// bytes, as busy and unscored; a vouched-for source may hold twice its share
// and no more. A source within its share still gets them, up to fifteen
// sixteenths of the cap; past that only a source holding 1 MiB or less does.
func TestFairShareReserve(t *testing.T) {
	lm, _, _ := newRepLimiter(t, byteLimits())
	hog := lm.newByteAccount(ep("198.51.100.1"), carrierDetail)
	mustReserve(t, hog, 99*mib)
	other := lm.newByteAccount(ep("198.51.100.2"), "")
	mustReserve(t, other, 99*mib)
	small := lm.newByteAccount(ep("198.51.100.3"), "")
	mustReserve(t, small, 20*mib) // 218 MiB: just under 218.75
	mustReserve(t, small, 1*mib)  // past it, within a share of 250/4
	refusedAt(t, hog.Reserve(1*mib), scopeClass, true)
	if lv := repLevel(lm, "198.51.100.1", trackProbe); lv != 0 {
		t.Fatalf("a refusal for fair share scored %v", lv)
	}
	mustReserve(t, small, 10*mib) // 229 MiB
	newcomer := lm.newByteAccount(ep("198.51.100.4"), "")
	mustReserve(t, newcomer, 1*mib) // 230 MiB
	vouch := lm.rep.registered(ep("198.51.100.1"))
	defer vouch()
	mustReserve(t, hog, 1*mib)                                       // 100 MiB: twice a share of 250/5
	refusedAt(t, hog.Reserve(1*mib), scopeSource, false)             // its own cap
	refusedAt(t, small.Reserve(5*mib), scopeClass, true)             // 236 MiB: past fifteen sixteenths
	mustReserve(t, lm.newByteAccount(ep("198.51.100.5"), ""), 1*mib) // a newcomer still may
}

// The fair share of a cap is the cap over one more than the sources holding
// bytes against it, counting the asker, and at least pendingBytesFairFloor.
func TestFairShare(t *testing.T) {
	lm, _, _ := newRepLimiter(t, byteLimits())
	total := countKey{kind: kindPendingBytes, scope: scopeTotal}
	share := func(c, held int64) int64 {
		lm.mu.Lock()
		defer lm.mu.Unlock()
		return lm.fairShareLocked(total, c, held)
	}
	if got := share(400*mib, 0); got != 200*mib {
		t.Fatalf("no one holding: share %d, want 200 MiB", got)
	}
	mustReserve(t, lm.newByteAccount(ep("198.51.100.1"), ""), 1)
	mustReserve(t, lm.newByteAccount(ep("198.51.100.2"), ""), 1)
	if got := share(400*mib, 1); got != 400*mib/3 {
		t.Fatalf("two holding, asker among them: share %d, want 400/3 MiB", got)
	}
	if got := share(400*mib, 0); got != 100*mib {
		t.Fatalf("two holding, asker not: share %d, want 100 MiB", got)
	}
	if got := share(2*mib, 0); got != pendingBytesFairFloor {
		t.Fatalf("a small cap: share %d, want the floor", got)
	}
}

// A few sources each at their own cap, with the defaults, crowd no one: a
// source holding nothing is still admitted, and still scored for a handshake
// cut off part-way, while one holding its share or less is excused. The
// sources over their share are not excused, and the new HTTPS sessions of
// those over it start small while others' do not.
func TestFewSourcesDoNotCrowdOthers(t *testing.T) {
	l := DefaultLimits()
	lm, _, _ := newRepLimiter(t, l)
	lm.rep.setSaturated(lm.pendingBytesExcused)
	stalled := penalty{track: trackProbe, reason: reasonStalled, weight: 1, saturable: true}
	var hogs []*byteAccount
	for i := 1; i <= 6; i++ {
		a := lm.newByteAccount(ep(fmt.Sprintf("198.51.100.%d", i)), carrierDetail)
		for a.Reserve(mib) == nil {
		}
		hogs = append(hogs, a)
	}
	if !lm.pendingBytesTight() {
		t.Fatal("six sources at their caps did not make the budget tight; the test needs it")
	}
	admitOK(t, lm, "203.0.113.10")
	lm.rep.score(ep("203.0.113.9"), stalled)
	if r := repReasons(lm, "203.0.113.9", trackProbe); r[reasonStalled] != 1 {
		t.Fatalf("a source holding nothing was not scored for a cut-off handshake: %v", r)
	}
	for _, a := range hogs[3:] {
		a.close() // their pipes ended: room for a newcomer's bytes
	}
	small := lm.newByteAccount(ep("203.0.113.11"), "")
	mustReserve(t, small, 64<<10)
	lm.rep.score(ep("203.0.113.11"), stalled)
	if r := repReasons(lm, "203.0.113.11", trackProbe); r[reasonStalled] != 0 {
		t.Fatalf("a source within its share was scored for a cut-off handshake: %v", r)
	}
	lm.rep.score(ep("198.51.100.1"), stalled)
	if r := repReasons(lm, "198.51.100.1", trackProbe); r[reasonStalled] != 1 {
		t.Fatalf("a source over its share was excused a cut-off handshake: %v", r)
	}
	if !lm.pendingBytesConstrain("198.51.100.1:1") {
		t.Fatal("a source over its share gets full-size HTTPS sessions")
	}
	if lm.pendingBytesConstrain("203.0.113.12:1") {
		t.Fatal("a source holding nothing gets small HTTPS sessions")
	}
}

// Streams over carrier pipes do not count against the class's pending cap:
// a stream over an authorized pipe is authorized traffic, and one over an
// unauthorized pipe is its pipe's.
func TestPipeStreamsSkipClassPending(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPendingClass = 2
	// The authorized pipe makes its block known; with a cap of 2 the
	// unknown tier's slice would be 1, which is not what this is about.
	l.UnknownShare = 0
	a, lm, _ := newAdmitter(t, l, 0)
	ps := newPipeStreams(t)
	tk := mustAdmit(t, a, "198.51.100.7:1")
	st, _ := ps.stream(t, tk)
	tk.Authorized()
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if _, err := lm.admitConn(connFrom(ip)); err != nil {
			t.Fatalf("%s: %v", ip, err)
		}
	}
	if _, err := lm.admitConn(connFrom("203.0.113.3")); err == nil {
		t.Fatal("a third TCP connection was admitted past a class pending cap of 2")
	}
	if _, err := lm.admitConn(st); err != nil {
		t.Fatalf("a stream over an authorized pipe was refused at the class pending cap: %v", err)
	}
}

// pendingBytesTight is half the broker-wide budget in use.
func TestPendingBytesTight(t *testing.T) {
	lm, _, _ := newRepLimiter(t, byteLimits())
	a := lm.newByteAccount(ep("203.0.113.1"), "")
	mustReserve(t, a, 99*mib)
	mustReserve(t, lm.newByteAccount(ep("203.0.113.2"), ""), 100*mib)
	if lm.pendingBytesTight() {
		t.Fatal("tight at 199 of 400")
	}
	mustReserve(t, a, 1*mib)
	if !lm.pendingBytesTight() {
		t.Fatal("not tight at 200 of 400")
	}
	unlimited := testLimiter(t, Limits{})
	if unlimited.pendingBytesTight() {
		t.Fatal("tight with no budget")
	}
}

// A pipe's account closes, returning what it holds, when the pipe is
// authorized and when it closes.
func TestPipeTicketReturnsBytes(t *testing.T) {
	for _, end := range []string{"authorized", "done"} {
		t.Run(end, func(t *testing.T) {
			a, lm, _ := newAdmitter(t, byteLimits(), 0)
			tk := mustAdmit(t, a, "198.51.100.1:1")
			if err := tk.Reserve(70); err != nil {
				t.Fatal(err)
			}
			if got := bytesHeld(lm, scopeTotal, "", ""); got != 70 {
				t.Fatalf("broker holds %d, want 70", got)
			}
			if end == "authorized" {
				tk.Authorized()
			} else {
				tk.Done()
			}
			if got := bytesHeld(lm, scopeTotal, "", ""); got != 0 {
				t.Fatalf("broker holds %d after the pipe was %s", got, end)
			}
			if err := tk.Reserve(1 << 20); err != nil {
				t.Fatalf("a pipe %s was refused bytes: %v", end, err)
			}
			tk.Release(70)
			if got := bytesHeld(lm, scopeTotal, "", ""); got != 0 {
				t.Fatalf("broker holds %d", got)
			}
		})
	}
}

// receiveBudget, for cedar: a stream over a pipe not yet authorized uses the
// pipe's account, and one over an authorized pipe none; a TCP connection
// gets its own; a loopback one none.
func TestReceiveBudget(t *testing.T) {
	a, lm, _ := newAdmitter(t, byteLimits(), 0)
	ps := newPipeStreams(t)
	tk := mustAdmit(t, a, "198.51.100.1:1")
	st, _ := ps.stream(t, tk)
	if b := lm.receiveBudget(st); b != byteBudget(tk.acct) {
		t.Fatalf("a stream on an unauthorized pipe got budget %v, want the pipe's account", b)
	}
	tk.Authorized()
	if b := lm.receiveBudget(st); b != nil {
		t.Fatalf("a stream on an authorized pipe got %v, want none", b)
	}

	tcp := lm.receiveBudget(connFrom("198.51.100.5"))
	if err := tcp.Reserve(30); err != nil {
		t.Fatal(err)
	}
	if got := bytesHeld(lm, scopeSource, defaultClassName, "198.51.100.5"); got != 30 {
		t.Fatalf("the source holds %d, want 30", got)
	}
	tcp.Release(30)
	if b := lm.receiveBudget(addrConn{remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}}); b != nil {
		t.Fatalf("a loopback connection got budget %v, want none", b)
	}
}

// A new pipe refused at its source's byte cap is given a time on the
// source's own schedule, not the shared one; refused for its fair share of
// its class's cap it is busy, for the shared schedule of pipes not yet
// authorized.
func TestByteCapRefusalSchedules(t *testing.T) {
	a, lm, _ := newAdmitter(t, byteLimits(), 0)
	mustReserve(t, lm.newByteAccount(ep("198.51.100.1"), ""), 100*mib)
	var last time.Duration
	for i := range 3 {
		_, err := a.admit(fmt.Sprintf("198.51.100.1:%d", i+1))
		var le *LimitError
		if !errors.As(err, &le) || le.What != string(kindPendingBytes) || le.Scope != scopeSource.String() {
			t.Fatalf("admit = %v, want a per-source pending-bytes refusal", err)
		}
		if wscarrier.Busy(err) {
			t.Fatal("a refusal at the source's own byte cap is busy")
		}
		d := wscarrier.RetryAfterOf(err)
		if d < wscarrier.MinRetryAfter || (i > 0 && d <= last) {
			t.Fatalf("refusal %d at the source's byte cap asked for %v after %v, want spread from 1s", i, d, last)
		}
		last = d
	}
	mustReserve(t, lm.newByteAccount(ep("198.51.100.2"), ""), 99*mib)
	mustReserve(t, lm.newByteAccount(ep("198.51.100.3"), ""), 20*mib) // 219 MiB: past seven eighths
	_, err := a.admit("198.51.100.2:1")                               // over its share
	var le *LimitError
	if !errors.As(err, &le) || le.Scope != scopeClass.String() || !wscarrier.Busy(err) {
		t.Fatalf("admit = %v, want a busy per-class pending-bytes refusal", err)
	}
	if lv := repLevel(lm, "198.51.100.1", trackProbe); lv != 0 {
		t.Fatalf("refusals of new pipes scored %v", lv)
	}
}

// A handshake cut off part-way on a stream of a pipe, or on a TCP connection,
// that was refused bytes for capacity -- a class or broker-wide cap -- is the
// broker's doing and never scores, though its source holds nothing; what is
// not a cut-off handshake still scores, and so does a cut-off handshake on a
// connection that was not refused.
func TestCapacityClosureIsNotScored(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPendingBytesClass = 1 * mib
	a, lm, _ := newAdmitter(t, l, 0)
	ps := newPipeStreams(t)
	partial := audit.Event{Type: audit.HandshakeFailed, Outcome: audit.Failure, Stage: audit.StageCommand,
		Reason: audit.ReasonIO, Opening: []byte{1, 0, 0, 0, 16}}
	wentAway := audit.Event{Type: audit.HandshakeFailed, Outcome: audit.Failure, Stage: audit.StageAuthenticate,
		Reason: audit.ReasonIO}
	garbage := audit.Event{Type: audit.HandshakeFailed, Outcome: audit.Failure, Stage: audit.StageCommand,
		Reason: audit.ReasonProtocol, Opening: []byte("GET / HT")}
	mustReserve(t, lm.newByteAccount(ep("198.51.100.9"), ""), 1*mib-100) // the class nearly full

	refusedTk := mustAdmit(t, a, "198.51.100.1:1")
	refusedSt, _ := ps.stream(t, refusedTk)
	refusedAt(t, refusedTk.Reserve(1000), scopeClass, true)
	lm.rep.observeConn(lm, refusedSt, partial)
	lm.rep.observeConn(lm, refusedSt, wentAway)
	if r := repReasons(lm, "198.51.100.1", trackProbe); r[reasonPartial] != 0 {
		t.Fatalf("a stream of a pipe refused for capacity was scored: %v", r)
	}
	if r := repReasons(lm, "198.51.100.1", trackAuth); r[reasonWentAway] != 0 {
		t.Fatalf("a stream of a pipe refused for capacity was scored: %v", r)
	}
	lm.rep.observeConn(lm, refusedSt, garbage)
	if r := repReasons(lm, "198.51.100.1", trackProbe); r[reasonNonCEDAR] != 1 {
		t.Fatalf("garbage on a pipe refused for capacity was not scored: %v", r)
	}

	okTk := mustAdmit(t, a, "198.51.100.2:1")
	okSt, _ := ps.stream(t, okTk)
	lm.rep.observeConn(lm, okSt, partial)
	if r := repReasons(lm, "198.51.100.2", trackProbe); r[reasonPartial] != 1 {
		t.Fatalf("a cut-off handshake on a pipe never refused was not scored: %v", r)
	}

	// Refused at its source's own cap: its source's doing, still scored.
	l2 := lockoutLimits(BanEnforce)
	l2.Default.MaxPendingBytes = 150
	a2, lm2, _ := newAdmitter(t, l2, 0)
	ownCapTk := mustAdmit(t, a2, "198.51.100.4:1")
	ownCapSt, _ := newPipeStreams(t).stream(t, ownCapTk)
	mustReserve(t, lm2.newByteAccount(ep("198.51.100.4"), ""), 100)
	refusedAt(t, ownCapTk.Reserve(100), scopeSource, false)
	lm2.rep.observeConn(lm2, ownCapSt, partial)
	if r := repReasons(lm2, "198.51.100.4", trackProbe); r[reasonPartial] != 1 {
		t.Fatalf("a pipe refused at its source's own cap was excused: %v", r)
	}

	refusedConn := connFrom("198.51.100.3")
	refusedAt(t, lm.receiveBudget(refusedConn).Reserve(1000), scopeClass, true)
	lm.rep.observeConn(lm, refusedConn, partial)
	if r := repReasons(lm, "198.51.100.3", trackProbe); r[reasonPartial] != 0 {
		t.Fatalf("a TCP connection refused for capacity was scored: %v", r)
	}
	otherConn := addrConn{remote: &net.TCPAddr{IP: net.ParseIP("198.51.100.3"), Port: 40001}}
	lm.rep.observeConn(lm, otherConn, partial)
	if r := repReasons(lm, "198.51.100.3", trackProbe); r[reasonPartial] != 1 {
		t.Fatalf("another connection from the same source was excused: %v", r)
	}
	if lm.closedForCapacity(refusedConn) {
		t.Fatal("a connection refused for capacity is remembered after the event about its end")
	}
	swept := connFrom("198.51.100.5")
	refusedAt(t, lm.receiveBudget(swept).Reserve(1000), scopeClass, true)
	lm.sweepCapacityClosed(time.Now().Add(capacityExcuseWindow))
	if lm.closedForCapacity(swept) {
		t.Fatal("a connection refused for capacity is remembered past capacityExcuseWindow")
	}

	// The excuse is for the handshake the refusal cut off, not the pipe's
	// life: past the window, a cut-off handshake on it scores again.
	refusedTk.acct.capacityAt.Store(time.Now().Add(-capacityExcuseWindow).UnixNano())
	lm.rep.observeConn(lm, refusedSt, partial)
	if r := repReasons(lm, "198.51.100.1", trackProbe); r[reasonPartial] != 1 {
		t.Fatalf("a pipe refused for capacity long ago was still excused: %v", r)
	}
}

// A source refused for its fair share is the pressure, not its victim: its
// cut-off handshakes still score, and so do those of a source refused at the
// class's cap while over its share.
func TestFairShareRefusalIsNotExcused(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPendingBytes = 64 * mib
	l.Default.MaxPendingBytesClass = 16 * mib
	a, lm, _ := newAdmitter(t, l, 0)
	ps := newPipeStreams(t)
	partial := audit.Event{Type: audit.HandshakeFailed, Outcome: audit.Failure, Stage: audit.StageCommand,
		Reason: audit.ReasonIO, Opening: []byte{1, 0, 0, 0, 16}}
	for i := 10; i < 14; i++ {
		mustReserve(t, lm.newByteAccount(ep(fmt.Sprintf("198.51.100.%d", i)), ""), 1*mib)
	}
	heavy := mustAdmit(t, a, "198.51.100.1:1")
	st, _ := ps.stream(t, heavy)
	for heavy.Reserve(64<<10) == nil {
	}
	for range 3 {
		lm.rep.observeConn(lm, st, partial)
	}
	if r := repReasons(lm, "198.51.100.1", trackProbe); r[reasonPartial] != 3 {
		t.Fatalf("the source over its fair share went unscored for cut-off handshakes: %v", r)
	}

	// Refused at the class's cap itself while over its share: the same.
	l2 := lockoutLimits(BanEnforce)
	l2.Default.MaxPendingBytesClass = 8 * mib
	a2, lm2, _ := newAdmitter(t, l2, 0)
	mustReserve(t, lm2.newByteAccount(ep("198.51.100.20"), ""), 3*mib)
	big := mustAdmit(t, a2, "198.51.100.21:1")
	bigSt, _ := newPipeStreams(t).stream(t, big)
	if err := big.Reserve(4 * mib); err != nil { // 7 MiB: up to seven eighths
		t.Fatal(err)
	}
	refusedAt(t, big.Reserve(2*mib), scopeClass, true) // past the cap, over a share of 8/3 MiB
	lm2.rep.observeConn(lm2, bigSt, partial)
	if r := repReasons(lm2, "198.51.100.21", trackProbe); r[reasonPartial] != 1 {
		t.Fatalf("a source over its share, refused at the class's cap, was excused: %v", r)
	}
}

// Sources ramping up a read at a time cannot together fill the class: the
// last sixteenth is kept for sources holding little, so one holding nothing
// still gets its first bytes.
func TestFairShareRampLeavesRoom(t *testing.T) {
	l := DefaultLimits()
	lm, _, _ := newRepLimiter(t, l)
	fill := func(ip string) {
		a := lm.newByteAccount(ep(ip), carrierDetail)
		for a.Reserve(64<<10) == nil {
		}
	}
	for i := 1; i <= 6; i++ {
		fill(fmt.Sprintf("198.51.100.%d", i))
	}
	// Each may hold up to 1 MiB of the last sixteenth, once its share is
	// that small; the rest stays free.
	if held := bytesHeld(lm, scopeClass, defaultClassName, ""); held > pendingBytesNewcomerLimit(l.Default.MaxPendingBytesClass)+6*pendingBytesFairFloor {
		t.Fatalf("six ramping sources took the class to %d of %d", held, l.Default.MaxPendingBytesClass)
	}
	mustReserve(t, lm.newByteAccount(ep("203.0.113.20"), carrierDetail), 64<<10)
}

// A vouched-for source may hold twice its fair share past seven eighths, not
// the whole of its own cap: with two other full sources it does not fill the
// class, and a source holding nothing still gets bytes.
func TestVouchedSourceGetsABoundedShare(t *testing.T) {
	l := DefaultLimits()
	lm, _, _ := newRepLimiter(t, l)
	fill := func(ip string) int64 {
		a := lm.newByteAccount(ep(ip), carrierDetail)
		var got int64
		for a.Reserve(64<<10) == nil {
			got += 64 << 10
		}
		return got
	}
	fill("198.51.100.1")
	fill("198.51.100.2")
	release := lm.rep.registered(ep("198.51.100.3"))
	defer release()
	got := fill("198.51.100.3")
	if got >= l.Default.MaxPendingBytes {
		t.Fatalf("a vouched source took its whole own cap (%d) past seven eighths", got)
	}
	mustReserve(t, lm.newByteAccount(ep("203.0.113.20"), ""), 64<<10)
}

// Carrier pipes do not count toward the class's pending cap, which covers
// TCP connections: the carrier's own limit on pipes not yet authorized bounds
// them broker-wide.
func TestPipesSkipClassPending(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPendingClass = 2
	a, lm, _ := newAdmitter(t, l, 0)
	for i := range 4 {
		mustAdmit(t, a, fmt.Sprintf("198.51.100.%d:1", i+1))
	}
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if _, err := lm.admitConn(connFrom(ip)); err != nil {
			t.Fatalf("a TCP connection from %s was refused with four pipes pending: %v", ip, err)
		}
	}
	if _, err := lm.admitConn(connFrom("203.0.113.3")); err == nil {
		t.Fatal("a third TCP connection was admitted past a class pending cap of 2")
	}
}

// A pipe the broker closes because it refused the pipe bytes at a class's
// cap, while its source held no more than its fair share, spends none of
// its source's pipe churn: the broker closed it. One refused for its fair
// share does.
func TestCapacityClosureSpendsNoPipeChurn(t *testing.T) {
	l := churnLimits()
	l.Default.MaxPendingBytesClass = 8 * mib
	a, lm, _ := newAdmitter(t, l, 0)
	// The class nearly full, by sources holding little each.
	for i := range 8 {
		n := mib
		if i == 7 {
			n = mib - 100
		}
		mustReserve(t, lm.newByteAccount(ep(fmt.Sprintf("198.51.100.%d", 20+i)), ""), n)
	}
	const src = "198.51.100.7"
	for i := range 5 {
		tk := mustAdmit(t, a, fmt.Sprintf("%s:%d", src, i+1))
		tk.Established()
		refusedAt(t, tk.Reserve(1000), scopeClass, true)
		tk.Done()
	}
	if tokens := churnTokens(lm, src); tokens < 2.9 {
		t.Fatalf("%.2f tokens left after pipes closed for capacity, want all 3", tokens)
	}

	l2 := churnLimits()
	l2.Default.MaxPendingBytesClass = 8 * mib
	a2, lm2, _ := newAdmitter(t, l2, 0)
	mustReserve(t, lm2.newByteAccount(ep("198.51.100.20"), ""), 3*mib)
	heavy := mustAdmit(t, a2, src+":1")
	heavy.Established()
	mustReserve(t, heavy.acct, 4*mib)                    // 7 MiB: seven eighths
	refusedAt(t, heavy.Reserve(1*mib), scopeClass, true) // over a share of 8/3 MiB
	heavy.Done()
	if tokens := churnTokens(lm2, src); tokens > 2.1 {
		t.Fatalf("%.2f tokens left after a pipe refused for its fair share closed, want 2", tokens)
	}
}
