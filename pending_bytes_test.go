package ccbserver

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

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

// byteLimits caps pending bytes at 100 per source, 250 for the default
// class and 400 broker-wide; class OTHER (203.0.113.0/24) has its own class
// cap of 1000.
func byteLimits() Limits {
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPendingBytes = 100
	l.Default.MaxPendingBytesClass = 250
	l.Total.MaxPendingBytes = 400
	other := l.Default
	other.MaxPendingBytesClass = 1000
	l.Classes = []NetworkClass{{Name: "OTHER", Networks: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, Limits: other}}
	return l
}

func bytesHeld(lm *limiter, scope limitScope, class, source string) int64 {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	return lm.bytes[countKey{kind: kindPendingBytes, scope: scope, class: class, source: source}]
}

// An account counts against its source, its class and the broker. Past its
// source's cap it is refused and the source scored, once; past the class's
// or the broker's it is refused as busy and nothing scores. Release never
// goes below zero, and close returns everything and stops counting.
func TestByteAccountCaps(t *testing.T) {
	lm, j, _ := newRepLimiter(t, byteLimits())
	a1 := lm.newByteAccount(ep("198.51.100.1"), carrierDetail)
	if err := a1.Reserve(60); err != nil {
		t.Fatal(err)
	}
	err := a1.Reserve(50)
	var le *LimitError
	if !errors.As(err, &le) || le.Scope != scopeSource.String() || le.Busy() {
		t.Fatalf("over the source cap: %v, want a per-source refusal that is not busy", err)
	}
	if !errors.As(a1.Reserve(50), &le) {
		t.Fatal("a second reservation over the source cap was not refused")
	}
	if r := repReasons(lm, "198.51.100.1", trackProbe); r[reasonByteCap] != 1 {
		t.Fatalf("scored %v; want byte_cap once for the account", r)
	}
	if lv := repLevel(lm, "198.51.100.1", trackProbe); lv != float64(byteCapPenalty.weight) {
		t.Fatalf("probe score %v, want %d", lv, byteCapPenalty.weight)
	}
	if got := bytesHeld(lm, scopeSource, defaultClassName, "198.51.100.1"); got != 60 {
		t.Fatalf("source holds %d after refusals, want 60", got)
	}

	a2 := lm.newByteAccount(ep("198.51.100.2"), "")
	if err := a2.Reserve(100); err != nil {
		t.Fatal(err)
	}
	a3 := lm.newByteAccount(ep("198.51.100.3"), "")
	err = a3.Reserve(100) // 260 in a class capped at 250
	if !errors.As(err, &le) || le.Scope != scopeClass.String() || !wscarrier.Busy(err) {
		t.Fatalf("over the class cap: %v, want a busy per-class refusal", err)
	}
	if lv := repLevel(lm, "198.51.100.3", trackProbe); lv != 0 {
		t.Fatalf("a refusal at the class cap scored %v", lv)
	}

	// Class OTHER has room; the broker (160 + 250 > 400) does not.
	a4 := lm.newByteAccount(ep("203.0.113.1"), "")
	if err := a4.Reserve(90); err != nil {
		t.Fatal(err)
	}
	a5 := lm.newByteAccount(ep("203.0.113.2"), "")
	if err := a5.Reserve(90); err != nil {
		t.Fatal(err)
	}
	a6 := lm.newByteAccount(ep("203.0.113.3"), "")
	err = a6.Reserve(90)
	if !errors.As(err, &le) || le.Scope != scopeTotal.String() || !wscarrier.Busy(err) {
		t.Fatalf("over the broker-wide cap: %v, want a busy broker-wide refusal", err)
	}

	a1.Release(1000)
	if got := bytesHeld(lm, scopeSource, defaultClassName, "198.51.100.1"); got != 0 {
		t.Fatalf("source holds %d after releasing more than it held", got)
	}
	if got := bytesHeld(lm, scopeTotal, "", ""); got != 280 {
		t.Fatalf("broker holds %d, want 280: a release past what an account holds took from others", got)
	}
	a2.close()
	a2.close()
	if err := a2.Reserve(1 << 20); err != nil {
		t.Fatalf("a closed account refused: %v", err)
	}
	a4.close()
	a5.close()
	if got := bytesHeld(lm, scopeTotal, "", ""); got != 0 {
		t.Fatalf("broker holds %d after every account closed or released", got)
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
		if err := a.Reserve(101); err == nil {
			t.Fatal("over the source cap was not refused")
		}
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

// A new connection or pipe is refused while its source or class holds its
// whole byte cap, or the broker seven eighths of its own; the refusal is busy
// and scores nothing.
func TestPendingBytesAdmission(t *testing.T) {
	lm, _, _ := newRepLimiter(t, byteLimits())
	refusedAt := func(ip string, scope limitScope) {
		t.Helper()
		_, err := lm.admitEndpoint(ep(ip))
		var le *LimitError
		if !errors.As(err, &le) || le.Scope != scope.String() || !le.Busy() || le.What != string(kindPendingBytes) {
			t.Fatalf("admitting %s: %v, want a busy %s pending-bytes refusal", ip, err, scope)
		}
		if lv := repLevel(lm, ip, trackProbe); lv != 0 {
			t.Fatalf("the refusal scored %v", lv)
		}
	}
	admitted := func(ip string) {
		t.Helper()
		r, err := lm.admitEndpoint(ep(ip))
		if err != nil {
			t.Fatalf("admitting %s: %v", ip, err)
		}
		r()
	}
	a1 := lm.newByteAccount(ep("198.51.100.1"), "")
	_ = a1.Reserve(99)
	admitted("198.51.100.1")
	_ = a1.Reserve(1)
	refusedAt("198.51.100.1", scopeSource)
	admitted("198.51.100.2")

	a2 := lm.newByteAccount(ep("198.51.100.2"), "")
	_ = a2.Reserve(100)
	a3 := lm.newByteAccount(ep("198.51.100.3"), "")
	_ = a3.Reserve(50) // the class holds 250
	refusedAt("198.51.100.4", scopeClass)
	admitted("203.0.113.1") // 250 < 350: room broker-wide

	a4 := lm.newByteAccount(ep("203.0.113.1"), "")
	_ = a4.Reserve(99) // 349
	admitted("203.0.113.2")
	_ = a4.Reserve(1) // 350 = 7/8 of 400
	refusedAt("203.0.113.2", scopeTotal)

	a1.close()
	a4.close()
	admitted("203.0.113.2")
}

// pendingBytesTight is half the broker-wide budget in use.
func TestPendingBytesTight(t *testing.T) {
	lm, _, _ := newRepLimiter(t, byteLimits())
	a := lm.newByteAccount(ep("203.0.113.1"), "")
	_ = a.Reserve(99)
	_ = lm.newByteAccount(ep("203.0.113.2"), "").Reserve(100)
	if lm.pendingBytesTight() {
		t.Fatal("tight at 199 of 400")
	}
	_ = a.Reserve(1)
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
// pipe's account; a TCP connection gets its own; a loopback one none.
func TestReceiveBudget(t *testing.T) {
	a, lm, _ := newAdmitter(t, byteLimits(), 0)
	ps := newPipeStreams(t)
	tk := mustAdmit(t, a, "198.51.100.1:1")
	st, _ := ps.stream(t, tk)
	if b := lm.receiveBudget(st); b != byteBudget(tk.acct) {
		t.Fatalf("a stream on an unauthorized pipe got budget %v, want the pipe's account", b)
	}
	tk.Authorized()
	b := lm.receiveBudget(st)
	if b == nil || b == byteBudget(tk.acct) {
		t.Fatalf("a stream on an authorized pipe got %v, want an account of its own", b)
	}
	if err := b.Reserve(10); err != nil {
		t.Fatal(err)
	}
	if got := bytesHeld(lm, scopeClass, defaultClassName, ""); got != 10 {
		t.Fatalf("the class holds %d, want the authorized pipe's stream's 10", got)
	}
	b.Release(10)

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
// source's own schedule, not the shared one; refused at its class's cap it
// is busy, for the shared schedule of pipes not yet authorized.
func TestByteCapRefusalSchedules(t *testing.T) {
	a, lm, _ := newAdmitter(t, byteLimits(), 0)
	_ = lm.newByteAccount(ep("198.51.100.1"), "").Reserve(100)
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
	_ = lm.newByteAccount(ep("198.51.100.2"), "").Reserve(100)
	_ = lm.newByteAccount(ep("198.51.100.3"), "").Reserve(50)
	_, err := a.admit("198.51.100.4:1")
	var le *LimitError
	if !errors.As(err, &le) || le.Scope != scopeClass.String() || !wscarrier.Busy(err) {
		t.Fatalf("admit = %v, want a busy per-class pending-bytes refusal", err)
	}
	if lv := repLevel(lm, "198.51.100.1", trackProbe); lv != 0 {
		t.Fatalf("refusals of new pipes scored %v", lv)
	}
}
