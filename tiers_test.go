package ccbserver

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// unknownIP is the i'th address in a range no test makes known, each in a
// /24 of its own when spread is set.
func unknownIP(i int, spread bool) string {
	if spread {
		return fmt.Sprintf("100.%d.%d.1", 64+i/256, i%256)
	}
	return fmt.Sprintf("100.64.%d.%d", i/250, 1+i%250)
}

// knownSiteIP is the i'th address of the known site, 198.51.100.0/24.
func knownSiteIP(i int) string { return fmt.Sprintf("198.51.100.%d", 1+i%250) }

// tierLimits is a policy with a class-wide pending cap of 100 and no
// per-source caps, so only the class's and the tiers' limits are seen.
func tierLimits() Limits {
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPending = 0
	l.Default.MaxPendingClass = 100
	l.Default.Connect = Rate{}
	return l
}

func makeKnown(lm *limiter, ip string) { lm.noteTrusted(ep(ip), trustCauseCommand) }

// admitHold admits a connection from ip and keeps its pending place,
// returning its release, or the refusal.
func admitHold(lm *limiter, ip string) (func(), error) { return lm.admitConn(connFrom(ip)) }

func asLimitError(t *testing.T, err error) *LimitError {
	t.Helper()
	var le *LimitError
	if !errors.As(err, &le) {
		t.Fatalf("got %v, want a *LimitError", err)
	}
	return le
}

// With no known block, or below three quarters of a cap, the tiers change
// nothing: unknown sources may fill the cap.
func TestTiersChangeNothingWithoutPressureOrKnownBlocks(t *testing.T) {
	lm, _, _ := newRepLimiter(t, tierLimits())
	for i := range 100 {
		if _, err := admitHold(lm, unknownIP(i, true)); err != nil {
			t.Fatalf("connection %d refused with no block known: %v", i, err)
		}
	}
	_, err := admitHold(lm, unknownIP(100, true))
	if le := asLimitError(t, err); le.Scope != scopeClass.String() {
		t.Fatalf("refused %v, want the class cap", le)
	}

	lm, _, _ = newRepLimiter(t, tierLimits())
	makeKnown(lm, knownSiteIP(0))
	for i := range 75 {
		if _, err := admitHold(lm, unknownIP(i, true)); err != nil {
			t.Fatalf("unknown connection %d refused below three quarters of the cap: %v", i, err)
		}
	}
}

// Past three quarters of the class's pending cap, the unknown tier holds at
// most its slice (15%); known sources may use the rest. The refusal is for
// capacity: Busy, and never scored.
func TestUnknownSliceOfClassPending(t *testing.T) {
	t.Run("known sources first", func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, tierLimits())
		makeKnown(lm, knownSiteIP(0))
		for i := range 70 {
			if _, err := admitHold(lm, knownSiteIP(i)); err != nil {
				t.Fatal(err)
			}
		}
		n := 0
		var refusal error
		for i := range 40 {
			if _, err := admitHold(lm, unknownIP(i, true)); err != nil {
				refusal = err
				break
			}
			n++
		}
		if n != 15 {
			t.Fatalf("%d unknown connections admitted beside 70 known, want the slice of 15", n)
		}
		le := asLimitError(t, refusal)
		if le.Scope != scopeTier.String() || !le.Busy() || le.tier != "unknown" {
			t.Fatalf("refusal %+v, want a Busy unknown-share refusal", le)
		}
		if r := repReasons(lm, unknownIP(15, true), trackProbe); len(r) != 0 {
			t.Fatalf("a capacity refusal scored: %v", r)
		}
		for i := 70; i < 85; i++ {
			if _, err := admitHold(lm, knownSiteIP(i)); err != nil {
				t.Fatalf("known connection %d refused within the cap: %v", i, err)
			}
		}
		if _, err := admitHold(lm, knownSiteIP(200)); asLimitError(t, err).Scope != scopeClass.String() {
			t.Fatalf("known connection past the cap: %v", err)
		}
	})
	t.Run("unknown flood first", func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, tierLimits())
		makeKnown(lm, knownSiteIP(0))
		var releases []func()
		for i := range 75 {
			r, err := admitHold(lm, unknownIP(i, true))
			if err != nil {
				t.Fatalf("unknown %d: %v", i, err)
			}
			releases = append(releases, r)
		}
		if _, err := admitHold(lm, unknownIP(75, true)); asLimitError(t, err).Scope != scopeTier.String() {
			t.Fatalf("76th unknown: %v", err)
		}
		for i := range 25 {
			if _, err := admitHold(lm, knownSiteIP(i)); err != nil {
				t.Fatalf("known connection %d refused while the unknown tier held three quarters: %v", i, err)
			}
		}
		// As the flood's handshakes end, it may take places again only up to
		// three quarters of the cap, and then only to its slice.
		for _, r := range releases[:70] {
			r()
		}
		n := 0
		for i := 100; i < 200; i++ {
			if _, err := admitHold(lm, unknownIP(i, true)); err != nil {
				break
			}
			n++
		}
		if n != 45 {
			t.Fatalf("%d unknown admitted with 5 unknown and 25 known held, want 45 (to three quarters)", n)
		}
	})
}

// byteTierLimits caps pending bytes at 100 MiB per class, with no other byte
// caps in the way.
func byteTierLimits() Limits {
	l := tierLimits()
	l.Default.MaxPendingBytes = 0
	l.Default.MaxPendingBytesClass = 100 * mib
	l.Total.MaxPendingBytes = 0
	return l
}

// Bytes held before authorization: past three quarters of the class's cap
// the unknown tier holds at most its slice, fair share applies within each
// tier, and a new unknown source is refused at accept while the tier holds
// its slice.
func TestUnknownSliceOfPendingBytes(t *testing.T) {
	t.Run("slice", func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, byteTierLimits())
		makeKnown(lm, knownSiteIP(0))
		known := lm.newByteAccount(ep(knownSiteIP(1)), "")
		mustReserve(t, known, 60*mib)
		var last *byteAccount
		n := 0
		for i := range 10 {
			a := lm.newByteAccount(ep(unknownIP(i, true)), "")
			if err := a.Reserve(5 * mib); err != nil {
				refusedAt(t, err, scopeTier, true)
				last = a
				break
			}
			n++
		}
		if n != 3 {
			t.Fatalf("%d unknown sources took 5 MiB beside 60 known, want 3 (15 MiB)", n)
		}
		if last.capacityAt.Load() == 0 {
			t.Fatal("a refusal for the unknown tier's slice was not excusable")
		}
		// The tier holds its slice: a new unknown source is refused at
		// accept, a known one is not, and known sources may hold more.
		if e := lm.pendingBytesRefusal(ep(unknownIP(50, true))); e == nil || e.Scope != scopeTier.String() || !e.Busy() {
			t.Fatalf("a new unknown source at accept with the tier full: %v", e)
		}
		if e := lm.pendingBytesRefusal(ep(knownSiteIP(2))); e != nil {
			t.Fatalf("a known source refused at accept: %v", e)
		}
		mustReserve(t, known, 10*mib)
	})
	t.Run("fair share within the unknown tier", func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, byteTierLimits())
		makeKnown(lm, knownSiteIP(0))
		mustReserve(t, lm.newByteAccount(ep(knownSiteIP(1)), ""), 70*mib)
		a := lm.newByteAccount(ep(unknownIP(0, true)), "")
		b := lm.newByteAccount(ep(unknownIP(1, true)), "")
		mustReserve(t, a, 8*mib)
		mustReserve(t, b, 4*mib)
		// The tier would hold 14 MiB of its 15, past seven eighths of it, and
		// b 6 MiB, past its share of the slice (15/3).
		err := b.Reserve(2 * mib)
		le := asLimitError(t, err)
		if le.Scope != scopeClass.String() || le.tier != "unknown" {
			t.Fatalf("refusal %+v, want fair share within the unknown tier", le)
		}
	})
	t.Run("known sources share among the known", func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, byteTierLimits())
		makeKnown(lm, knownSiteIP(0))
		mustReserve(t, lm.newByteAccount(ep(knownSiteIP(1)), ""), 50*mib)
		for i := range 20 {
			mustReserve(t, lm.newByteAccount(ep(unknownIP(i, true)), ""), 512<<10)
		}
		// Past seven eighths: among all 22 holders a newcomer's share would
		// be under 5 MiB; among the two known ones it is a third of the cap.
		if err := lm.newByteAccount(ep(knownSiteIP(2)), "").Reserve(30 * mib); err != nil {
			t.Fatalf("a known source held to a share among unknown holders: %v", err)
		}
	})
}

// The unknown tier's slice of the listener's limit on carrier pipes not yet
// authorized. The refusal is Busy, so the listener tells it a time on the
// schedule for that limit.
func TestUnknownSliceOfUnauthorizedPipes(t *testing.T) {
	l := tierLimits()
	l.Default.MaxPendingClass = 0
	a, lm, _ := newAdmitter(t, l, 0)
	a.setCaps(100, 0)
	makeKnown(lm, knownSiteIP(0))
	n := 0
	var refusal error
	for i := range 100 {
		if _, err := a.admit(unknownIP(i, true) + ":1"); err != nil {
			refusal = err
			break
		}
		n++
	}
	if n != 75 {
		t.Fatalf("%d unknown pipes admitted, want 75", n)
	}
	le := asLimitError(t, refusal)
	if le.Scope != scopeTier.String() || !wscarrier.Busy(refusal) {
		t.Fatalf("refusal %+v, want Busy at the unknown share", le)
	}
	for i := range 25 {
		mustAdmit(t, a, knownSiteIP(i)+":1")
	}
	if p, _ := a.unknownHeld(); p != 75 {
		t.Fatalf("unknown pipes counted %d, want 75", p)
	}
}

// asnTierData puts 192.0.0.0/16 in AS64500, 198.51.100.0/24 in AS64501,
// 203.0.113.0/24 in both AS64501 and AS64502, and 100.64.0.0/10 in
// AS64503.
const asnTierData = "" +
	"192.0.0.0\t16\t64500\n" +
	"198.51.100.0\t24\t64501\n" +
	"203.0.113.0\t24\t64502_64501\n" +
	"100.64.0.0\t10\t64503\n"

// Every unknown source counts against a budget for its origin ASNs, a
// quarter of its class's pending cap. A known source counts and is not
// refused. A multi-origin prefix has a budget of its own.
func TestASNBudgetForPending(t *testing.T) {
	l := tierLimits()
	l.ASNTable = parseTable(t, asnTierData)
	lm, _, _ := newRepLimiter(t, l)
	for i := range 25 {
		if _, err := admitHold(lm, fmt.Sprintf("192.0.2.%d", i+1)); err != nil {
			t.Fatalf("AS64500 source %d: %v", i, err)
		}
	}
	_, err := admitHold(lm, "192.0.2.100")
	le := asLimitError(t, err)
	if le.Scope != scopeASN.String() || !le.Busy() || le.asn != "AS64500" {
		t.Fatalf("refusal %+v, want AS64500's budget", le)
	}
	if _, err := admitHold(lm, "203.0.113.1"); err != nil {
		t.Fatalf("a multi-origin prefix shares AS64500's budget? %v", err)
	}
	makeKnown(lm, "192.0.3.1")
	for i := range 5 {
		if _, err := admitHold(lm, fmt.Sprintf("192.0.3.%d", i+1)); err != nil {
			t.Fatalf("a known source refused at its ASN's budget: %v", err)
		}
	}
	if _, err := admitHold(lm, "192.0.2.101"); asLimitError(t, err).Scope != scopeASN.String() {
		t.Fatalf("unknown AS64500 source after known ones joined: %v", err)
	}
}

// The ASN budget for bytes held before authorization: a quarter of the
// class's cap.
func TestASNBudgetForBytes(t *testing.T) {
	l := byteTierLimits()
	l.ASNTable = parseTable(t, asnTierData)
	lm, _, _ := newRepLimiter(t, l)
	for i := range 5 {
		mustReserve(t, lm.newByteAccount(ep(fmt.Sprintf("192.0.2.%d", i+1)), ""), 5*mib)
	}
	a := lm.newByteAccount(ep("192.0.2.50"), "")
	err := a.Reserve(1)
	if le := asLimitError(t, err); le.Scope != scopeASN.String() || !le.Busy() {
		t.Fatalf("refusal %+v", le)
	}
	if a.capacityAt.Load() == 0 {
		t.Fatal("an ASN budget refusal was not excusable")
	}
	if e := lm.pendingBytesRefusal(ep("192.0.2.51")); e == nil || e.Scope != scopeASN.String() {
		t.Fatalf("new AS64500 source at accept: %v", e)
	}
	if e := lm.pendingBytesRefusal(ep("198.51.100.1")); e != nil {
		t.Fatalf("another ASN refused: %v", e)
	}
}

// A lockout halves its source's ASN budget, down to a sixteenth, whether or
// not the ASN has a known block; it doubles back an hour after the last.
// The lockout's record says so.
func TestASNBudgetShrinksAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := tierLimits()
		l.ASNTable = parseTable(t, asnTierData)
		lm, j, _ := newRepLimiter(t, l)
		lm.setJournal(j)
		p := lm.policy()
		budget := func(k string) int { return lm.asnPendingCap(p, p.def, k, time.Now()) }
		if budget("AS64503") != 25 {
			t.Fatalf("budget %d, want 25", budget("AS64503"))
		}
		lockOutFor(t, lm, "100.64.0.1")
		if budget("AS64503") != 12 {
			t.Fatalf("after a lockout, budget %d, want 12", budget("AS64503"))
		}
		starts := j.of(recordLockoutStart)
		if detailInt(t, starts[0], "ASNBudgetShrink") != 1 || starts[0].Details["Tier"] != "unknown" {
			t.Fatalf("lockout record %+v", starts[0])
		}
		for i := 2; i <= 6; i++ {
			lockOutFor(t, lm, fmt.Sprintf("100.64.0.%d", i))
		}
		if got := budget("AS64503"); got != minASNPending {
			t.Fatalf("after six lockouts, budget %d, want the floor %d", got, minASNPending)
		}
		time.Sleep(asnRecovery)
		if lvl := lm.asn.level("AS64503", time.Now()); lvl != maxASNShrink-1 {
			t.Fatalf("an hour later, halved %d times, want %d", lvl, maxASNShrink-1)
		}
		time.Sleep(3 * asnRecovery)
		if got := budget("AS64503"); got != 25 {
			t.Fatalf("four hours later, budget %d, want 25", got)
		}
		if lm.asn.shrunk(time.Now()) != 0 {
			t.Fatal("a recovered budget still counts as shrunk")
		}

		// An ASN with a known block shrinks too: its budget only ever
		// refuses unknown sources.
		makeKnown(lm, "192.0.9.1")
		lockOutFor(t, lm, "192.0.2.1")
		if budget("AS64500") != 12 {
			t.Fatalf("a lockout in an ASN with a known block left its budget at %d, want 12", budget("AS64500"))
		}
		if _, err := admitHold(lm, "192.0.9.2"); err != nil {
			t.Fatalf("a known source refused: %v", err)
		}
	})
}

// Refusals by the tiers and the ASN budgets are summarised in one record
// per resource, class and ASN key each minute, and are never scored.
func TestPriorityRefusalsRecorded(t *testing.T) {
	l := tierLimits()
	l.ASNTable = parseTable(t, asnTierData)
	l.ASNShare = 10 // 10 of 100
	lm, j, _ := newRepLimiter(t, l)
	lm.setJournal(j)
	for i := range 15 {
		_, _ = admitHold(lm, fmt.Sprintf("192.0.2.%d", i+1))
	}
	lm.refusals.flushPriority(time.Now())
	recs := j.of(recordAdmissionLimited)
	if len(recs) != 1 {
		t.Fatalf("records %+v, want one summary", recs)
	}
	r := recs[0]
	if r.Reason != "asn_budget" || r.Subject != string(kindPending) || detailInt(t, r, "Refused") != 5 ||
		detailInt(t, r, "Sources") != 5 || r.Details["ASNKey"] != "AS64500" || r.Details["Tier"] != "unknown" ||
		r.Details["Class"] != defaultClassName {
		t.Fatalf("summary %+v", r)
	}
	if asns, _ := r.Details["ASNs"].([]any); len(asns) != 1 || asns[0] != int64(64500) {
		t.Fatalf("ASNs %v", r.Details["ASNs"])
	}
	for i := range 15 {
		if len(repReasons(lm, fmt.Sprintf("192.0.2.%d", i+1), trackProbe)) != 0 {
			t.Fatal("a refusal by an ASN budget scored")
		}
	}
	lm.refusals.flushPriority(time.Now())
	if len(j.of(recordAdmissionLimited)) != 1 {
		t.Fatal("a minute with no refusals wrote a summary")
	}
}

// floodTable puts each of 400 /24s from 100.64.0.0 in one of 100 ASNs, and
// the known site's /24 in AS64501.
func floodTable(t *testing.T) *ASNTable {
	t.Helper()
	data := "198.51.100.0\t24\t64501\n"
	for i := range 400 {
		data += fmt.Sprintf("100.%d.%d.0\t24\t%d\n", 64+i/256, i%256, 65000+i%100)
	}
	return parseTable(t, data)
}

// restartSim drives a pipe admitter as a carrier listener would after a
// broker restart: a big site of sites pipes behind one known address, all
// reconnecting, while a flood from many unknown blocks and ASNs opens pipes
// that never authorize and are closed by the probation.
type restartSim struct {
	t         *testing.T
	a         *pipeAdmitter
	maxUnauth int
	// listener is the listener's own count of pipes not yet authorized.
	listener int

	siteLeft, siteDone int
	siteWaiting        []*pipeTicket // admitted, authorized at the next tick
	floodHeld          [][]*pipeTicket
	floodNow           int
	floodMax           int
	siteRefusedByTier  int
	siteRefusedByCap   int
	siteRefusedOther   error
	floodRefusedByTier int
}

const probationTicks = 60

func (s *restartSim) open(remote string, bytes int) (*pipeTicket, error) {
	tk, err := s.a.admit(remote)
	if err != nil {
		return nil, err
	}
	t := tk.(*pipeTicket)
	if s.listener >= s.maxUnauth {
		t.Done() // the listener's own limit on pipes not yet authorized
		return nil, errListenerFull
	}
	s.listener++
	if err := t.Reserve(bytes); err != nil {
		s.listener--
		t.Done()
		return nil, err
	}
	return t, nil
}

var errListenerFull = errors.New("listener: too many pipes not yet authorized")

func (s *restartSim) tick(tick int, flood bool) {
	// Last tick's site pipes are authorized now.
	for _, t := range s.siteWaiting {
		t.commandAuthorizes(true)
		t.Authorized()
		s.listener--
		s.siteDone++
	}
	s.siteWaiting = nil
	// The probation closes the flood's pipes from probationTicks ago.
	if len(s.floodHeld) > probationTicks {
		for _, t := range s.floodHeld[0] {
			t.Done()
			s.listener--
			s.floodNow--
		}
		s.floodHeld = s.floodHeld[1:]
	}
	var held []*pipeTicket
	if flood {
		for i := range 400 {
			t, err := s.open(unknownIP((tick*400+i)%400, true)+":1", 64<<10)
			if err != nil {
				if le := (*LimitError)(nil); errors.As(err, &le) && le.Scope == scopeTier.String() {
					s.floodRefusedByTier++
				}
				continue
			}
			held = append(held, t)
			s.floodNow++
		}
	}
	s.floodHeld = append(s.floodHeld, held)
	s.floodMax = max(s.floodMax, s.floodNow)
	// The site's brokers come back as places free, as their Retry-After
	// tells them, plus one each tick that finds none.
	for range min(s.siteLeft, max(s.maxUnauth-s.listener, 0)+1) {
		t, err := s.open("198.51.100.10:1", 4<<10)
		if err != nil {
			var le *LimitError
			switch {
			case errors.Is(err, errListenerFull):
				s.siteRefusedByCap++
			case errors.As(err, &le) && le.Scope == scopeTier.String():
				s.siteRefusedByTier++
			default:
				s.siteRefusedOther = err
			}
			continue
		}
		s.siteLeft--
		s.siteWaiting = append(s.siteWaiting, t)
	}
}

// runRestart restarts a broker that knew the site's block, with the given
// unknown share, and returns how many ticks the site took to get all its
// pipes authorized, with the simulation.
func runRestart(t *testing.T, share, maxTicks int) (int, *restartSim) {
	t.Helper()
	path := t.TempDir() + "/" + TrustFileName
	l := DefaultLimits()
	l.ASNTable = floodTable(t)
	l.UnknownShare = share
	before, _, _ := newRepLimiter(t, l)
	_, _ = before.blocks.load(path)
	makeKnown(before, "198.51.100.10")
	before.blocks.saveIfDue(time.Now(), true)

	lm, _, _ := newRepLimiter(t, l)
	if n, err := lm.blocks.load(path); err != nil || n != 1 {
		t.Fatalf("restart restored %d blocks: %v", n, err)
	}
	a := newPipeAdmitter(lm, 0, true)
	a.setCaps(wscarrier.DefaultMaxUnauthorized, 0)
	s := &restartSim{t: t, a: a, maxUnauth: wscarrier.DefaultMaxUnauthorized}
	// The flood is already in full swing when the site's brokers come back.
	for tick := range 5 {
		s.tick(tick, true)
	}
	s.siteLeft = 10000
	for tick := 5; tick < 5+maxTicks; tick++ {
		s.tick(tick, true)
		if s.siteDone == 10000 {
			return tick - 5, s
		}
	}
	return -1, s
}

// A broker restart: 10,000 inside brokers behind one address in a known
// block reconnect while a flood from 400 unknown blocks in 100 ASNs holds
// every pipe it can. The site gets in at the rate its own pending cap
// allows, and the flood never holds more than three quarters of the limit
// on pipes not yet authorized. Without the tiers, the flood fills that
// limit and the site waits on the probation.
func TestBigSiteRestartUnderFlood(t *testing.T) {
	ticks, s := runRestart(t, DefaultUnknownShare, 2*probationTicks)
	if ticks < 0 {
		t.Fatalf("the site got %d of 10000 pipes in; last other refusal: %v", s.siteDone, s.siteRefusedOther)
	}
	if ticks > 2*10000/256 {
		t.Errorf("the site took %d ticks, want about %d at its pending cap of 256", ticks, 10000/256)
	}
	if s.siteRefusedByTier != 0 {
		t.Errorf("the known site was refused %d times for the unknown share", s.siteRefusedByTier)
	}
	if limit := wscarrier.DefaultMaxUnauthorized * 3 / 4; s.floodMax > limit {
		t.Errorf("the flood held %d pipes not yet authorized, past three quarters (%d)", s.floodMax, limit)
	}
	if s.floodRefusedByTier == 0 {
		t.Error("the flood was never refused for the unknown share, so this proves nothing")
	}

	t.Logf("with the tiers: %d ticks; flood held at most %d", ticks, s.floodMax)
	off, so := runRestart(t, 0, probationTicks)
	t.Logf("without: %d ticks (-1: not within the probation)", off)
	if off >= 0 {
		t.Errorf("without the tiers the site still got in within %d ticks; the flood is too weak to show anything", off)
	}
	if so.siteRefusedByCap == 0 {
		t.Error("without the tiers the site was never refused at the listener's limit")
	}
}

// The knobs: CCB_LIMIT_HTTPS_SESSIONS per class, CCB_LIMIT_UNKNOWN_SHARE and
// CCB_LIMIT_ASN_SHARE broker-wide, in per cent.
func TestPriorityKnobs(t *testing.T) {
	l, err := LimitsFromConfig(mapConfig(map[string]string{
		"CCB_LIMIT_HTTPS_SESSIONS":      "32",
		"CCB_LIMIT_UNKNOWN_SHARE":       "20",
		"CCB_LIMIT_ASN_SHARE":           "0",
		"CCB_LIMIT_CLASSES":             "SITE",
		"CCB_LIMIT_SITE_NETWORKS":       "192.0.2.0/24",
		"CCB_LIMIT_SITE_HTTPS_SESSIONS": "128",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if l.Default.HTTPSSessions != 32 || l.Classes[0].Limits.HTTPSSessions != 128 || l.UnknownShare != 20 || l.ASNShare != 0 {
		t.Fatalf("limits %+v", l)
	}
	def := DefaultLimits()
	if def.Default.HTTPSSessions != 64 || def.UnknownShare != 15 || def.ASNShare != 25 {
		t.Fatalf("defaults %d %d %d", def.Default.HTTPSSessions, def.UnknownShare, def.ASNShare)
	}
	for _, bad := range []map[string]string{
		{"CCB_LIMIT_UNKNOWN_SHARE": "101"},
		{"CCB_LIMIT_ASN_SHARE": "-1"},
		{"CCB_LIMIT_HTTPS_SESSIONS": "lots"},
	} {
		if _, err := LimitsFromConfig(mapConfig(bad)); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	if lines := strings.Join(def.Describe(), "\n"); !strings.Contains(lines, "https_sessions<=64") ||
		!strings.Contains(lines, "unknown_share=15% asn_share=25%") {
		t.Errorf("policy lines %s", lines)
	}
}

func TestSpoolFileCovered(t *testing.T) {
	for _, tc := range []struct {
		valid string
		want  bool
	}{
		{"", false},
		{"job_queue.log, htc-ccb-sessions.db*", false},
		{"job_queue.log htc-ccb-trust.json*", true},
		{"htc-ccb-trust.json", true},
		{"htc-ccb-*", true},
	} {
		if got := SpoolFileCovered(tc.valid, TrustFileName); got != tc.want {
			t.Errorf("SpoolFileCovered(%q) = %v", tc.valid, got)
		}
	}
}

// The collector ad describes the admission priorities.
func TestPublishPriorities(t *testing.T) {
	l := tierLimits()
	l.ASNTable = parseTable(t, asnTierData)
	srv, _, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}
	lm := srv.limits
	makeKnown(lm, "198.51.100.1")
	makeKnown(lm, "203.0.113.1")
	_, _ = admitHold(lm, "100.64.0.1")
	lockOutFor(t, lm, "100.64.0.2")
	srv.pipes.setCaps(100, 100)
	_, _ = srv.pipes.admitHTTPS("100.64.0.3:1")
	ad := statsAd(srv)
	for attr, want := range map[string]int64{
		"CCBKnownBlocks":          2,
		"CCBKnownASNs":            2,
		"CCBUnknownPending":       1, // the TCP connection; pipes count apart
		"CCBASNBudgetsShrunk":     1,
		"CCBASNBudgetShrinks":     1,
		"CCBUnknownCarrierPipes":  1,
		"CCBUnknownHTTPSSessions": 1,
	} {
		if got, ok := ad.EvaluateAttrInt(attr); !ok || got != want {
			t.Errorf("%s = %d (%v), want %d", attr, got, ok, want)
		}
	}
	for _, attr := range []string{"CCBUnknownPendingBytes", "CCBHTTPSAllowancesRaised", "CCBUnknownShareRefusals",
		"CCBASNBudgetRefusals", "CCBHTTPSAllowanceRefusals", "CCBHTTPSAllowanceResets"} {
		if _, ok := ad.EvaluateAttrInt(attr); !ok {
			t.Errorf("%s is not published", attr)
		}
	}
}

// In observe mode a lockout is only recorded: it neither demotes a block
// nor halves an ASN budget.
func TestObserveModeChangesNoPriorities(t *testing.T) {
	l := lockoutLimits(BanObserve)
	l.ASNTable = parseTable(t, asnTierData)
	lm, j, _ := trustLimiter(t, l, newFakeClock())
	makeKnown(lm, "198.51.100.1")
	for _, ip := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9", "100.64.0.1"} {
		for range 20 {
			lm.rep.score(ep(ip), silentPipePenalty)
		}
	}
	if len(j.of(recordLockoutStart)) != 4 {
		t.Fatalf("%d observed lockouts, want 4", len(j.of(recordLockoutStart)))
	}
	if !known(lm, "198.51.100.1") || lm.asn.shrunk(time.Now()) != 0 {
		t.Fatal("observed lockouts demoted a block or shrank an ASN budget")
	}
}

// Carrier pipes not yet authorized have a per-ASN budget of their own, a
// quarter of the listener's limit on them; a known source is not refused at
// it.
func TestASNBudgetForUnauthorizedPipes(t *testing.T) {
	l := tierLimits()
	l.ASNTable = parseTable(t, asnTierData)
	a, lm, _ := newAdmitter(t, l, 0)
	a.setCaps(100, 0)
	var held []*pipeTicket
	for i := range 25 {
		held = append(held, mustAdmit(t, a, fmt.Sprintf("192.0.2.%d:1", i+1)))
	}
	_, err := a.admit("192.0.2.100:1")
	if le := asLimitError(t, err); le.Scope != scopeASN.String() || !wscarrier.Busy(err) || le.asn != "AS64500" {
		t.Fatalf("refusal %+v, want AS64500's budget", le)
	}
	mustAdmit(t, a, "198.51.100.1:1") // another ASN
	// An authorized pipe frees its place (authorized by CLAIMTOBE, so its
	// block stays unknown).
	authorizeClaimToBe(held[0])
	mustAdmit(t, a, "192.0.2.101:1")
	if _, err := a.admit("192.0.2.102:1"); err == nil {
		t.Fatal("the budget let a 26th pipe in")
	}
	makeKnown(lm, "192.0.3.1")
	mustAdmit(t, a, "192.0.3.2:1")
}

// Each minute records at most ten ASN keys per resource and class, the
// busiest, and folds the rest into one "others" record.
func TestPriorityRecordsFoldOtherASNs(t *testing.T) {
	data := ""
	for i := range 15 {
		data += fmt.Sprintf("100.64.%d.0\t24\t%d\n", i, 65000+i)
	}
	l := tierLimits()
	l.ASNTable = parseTable(t, data)
	l.ASNShare = 1 // one place per ASN key
	lm, j, _ := newRepLimiter(t, l)
	lm.setJournal(j)
	for i := range 15 {
		_, _ = admitHold(lm, fmt.Sprintf("100.64.%d.1", i))
		for k := range 1 + i%3 {
			_, _ = admitHold(lm, fmt.Sprintf("100.64.%d.%d", i, 2+k))
		}
	}
	lm.refusals.flushPriority(time.Now())
	recs := j.of(recordAdmissionLimited)
	if len(recs) != 11 {
		t.Fatalf("%d records, want 10 and one for the others", len(recs))
	}
	others := recs[10]
	if others.Details["ASNKey"] != othersASNKey || detailInt(t, others, "ASNKeys") != 5 || others.Details["ASNs"] != nil {
		t.Fatalf("others record %+v", others)
	}
	total := int64(0)
	for _, r := range recs {
		total += detailInt(t, r, "Refused")
	}
	if total != 30 {
		t.Fatalf("%d refusals recorded, want 30", total)
	}
	for _, r := range recs[:10] {
		if detailInt(t, r, "Refused") < detailInt(t, others, "Refused")/5 {
			t.Fatalf("a quieter key %v was recorded over a busier one", r.Details["ASNKey"])
		}
	}
}

// Without a prefix-to-AS table, the log does not claim the pool has no
// ASNs.
func TestKnownBlocksLoggedWithoutTable(t *testing.T) {
	srv, lc, err := asnServer(t, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	_ = srv
	if n := len(lc.linesWith("known address blocks: the pool is these")); n != 0 {
		t.Fatalf("%d lines naming ASNs with no table", n)
	}
	if len(lc.linesWith("known address blocks blocks=0 asn_table=none")) != 1 {
		t.Fatal("no line saying there is no table")
	}
}

// A new prefix-to-AS table put in force at run time (a download) recounts
// the known ASNs by it, and what was counted against an ASN key under the
// old table is given back under that key.
func TestASNTableSwap(t *testing.T) {
	l := tierLimits()
	l.ASNTable = parseTable(t, asnTierData)
	lm, _, _ := newRepLimiter(t, l)
	makeKnown(lm, "198.51.100.1")
	if got := lm.blocks.knownASNs(); !slices.Equal(got, []string{"AS64501"}) {
		t.Fatalf("known ASNs %v", got)
	}
	release, err := admitHold(lm, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	acct := lm.newByteAccount(ep("192.0.2.2"), "")
	mustReserve(t, acct, 4096)

	l2 := l
	l2.ASNTable = parseTable(t, "198.51.100.0\t24\t64999\n192.0.0.0\t16\t65000\n")
	p2, err := compilePolicy(l2)
	if err != nil {
		t.Fatal(err)
	}
	lm.setTable(p2)
	if got := lm.blocks.knownASNs(); !slices.Equal(got, []string{"AS64999"}) {
		t.Fatalf("known ASNs after the swap %v, want AS64999", got)
	}
	if _, err := admitHold(lm, "192.0.2.3"); err != nil {
		t.Fatal(err)
	}
	lm.mu.Lock()
	n := lm.counts[countKey{kind: kindPending, scope: scopeASN, class: defaultClassName, source: "AS65000"}]
	lm.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d counted under the new key, want 1", n)
	}
	release()
	acct.close()
	lm.mu.Lock()
	defer lm.mu.Unlock()
	for k := range lm.counts {
		if k.source == "AS64500" {
			t.Fatalf("a count under the old key was left behind: %v", lm.counts)
		}
	}
	for k := range lm.bytes {
		if k.source == "AS64500" {
			t.Fatalf("bytes under the old key were left behind: %v", lm.bytes)
		}
	}
}

// A key with a known block is halved at most twice, to a quarter, however
// many of its sources are locked out; one with none, to a sixteenth. A key
// halved more before it gained a known block reads at the higher floor.
func TestKnownASNShrinkFloor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := tierLimits()
		l.ASNTable = parseTable(t, asnTierData)
		lm, j, _ := newRepLimiter(t, l)
		lm.setJournal(j)
		p := lm.policy()
		budget := func(k string) int { return lm.asnPendingCap(p, p.def, k, time.Now()) }
		for i := 1; i <= 6; i++ {
			lockOutFor(t, lm, fmt.Sprintf("100.64.0.%d", i))
		}
		if got := budget("AS64503"); got != minASNPending {
			t.Fatalf("a key with no known block at %d, want the sixteenth's floor %d", got, minASNPending)
		}
		makeKnown(lm, "192.0.9.1")
		for i := 1; i <= 6; i++ {
			lockOutFor(t, lm, fmt.Sprintf("192.0.2.%d", i))
		}
		if got := budget("AS64500"); got != 25>>maxKnownASNShrink {
			t.Fatalf("a key with a known block at %d, want a quarter, %d", got, 25>>maxKnownASNShrink)
		}
		starts := j.of(recordLockoutStart)
		if detailInt(t, starts[len(starts)-1], "ASNBudgetShrink") != maxKnownASNShrink {
			t.Fatalf("the record says %v halvings", starts[len(starts)-1].Details["ASNBudgetShrink"])
		}
		makeKnown(lm, "100.64.9.1")
		if got := budget("AS64503"); got != 25>>maxKnownASNShrink {
			t.Fatalf("a key that gained a known block reads %d, want a quarter", got)
		}
		lockOutFor(t, lm, "100.64.0.20")
		starts = j.of(recordLockoutStart)
		if detailInt(t, starts[len(starts)-1], "ASNBudgetShrink") != maxKnownASNShrink {
			t.Fatalf("the record for a key now known says %v halvings", starts[len(starts)-1].Details["ASNBudgetShrink"])
		}
	})
}
