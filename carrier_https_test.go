package ccbserver

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// httpsAdmitter is an admitter on clk with HTTPS limits, and no pending or
// byte caps in the way.
func httpsAdmitter(t *testing.T, clk *fakeClock) (*pipeAdmitter, *limiter) {
	t.Helper()
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPending = 0
	l.Default.MaxPendingClass = 0
	a, lm, _ := newAdmitter(t, l, 0)
	a.now = clk.now
	return a, lm
}

// openHTTPS admits HTTPS sessions from remote until one is refused, and
// returns those admitted and the refusal.
func openHTTPS(t *testing.T, a *pipeAdmitter, remote string, max int) ([]*pipeTicket, error) {
	t.Helper()
	var out []*pipeTicket
	for range max {
		tk, err := a.admitHTTPS(remote)
		if err != nil {
			return out, err
		}
		out = append(out, tk.(*pipeTicket))
	}
	return out, nil
}

// authorizeClaimToBe authorizes t by a CLAIMTOBE command, which does not make
// its block known.
func authorizeClaimToBe(t *pipeTicket) {
	t.commandAuthorizes(false)
	t.Authorized()
}

// demoteSite makes 198.51.100.0/24 known and then demotes it with ten
// sources' lockouts, so its sources are unknown and a handful of
// authorizations does not learn it again.
func demoteSite(t *testing.T, lm *limiter) {
	t.Helper()
	makeKnown(lm, "198.51.100.1")
	for i := range 10 {
		lockOutFor(t, lm, fmt.Sprintf("198.51.100.%d", 20+i))
	}
	if known(lm, "198.51.100.1") {
		t.Fatal("setup: the block was not demoted")
	}
}

// authorizeReal authorizes t by a command from a real identity.
func authorizeReal(t *pipeTicket) {
	t.commandAuthorizes(true)
	t.Authorized()
}

// An unknown source starts with an allowance of 4 HTTPS sessions, which
// doubles with each of its sessions authorized as a real identity (not by
// CLAIMTOBE), up to its class's cap of 64; halves for each hour with none;
// and, when a session is closed for not being authorized in time, goes
// back to 4 more than the sessions it holds authorized. Refusals over it are
// told a time on the source's own schedule, and never score. WebSocket
// pipes are not counted.
func TestHTTPSAllowanceSlowStart(t *testing.T) {
	const src = "198.51.100.5:1"
	clk := newFakeClock()
	a, lm := httpsAdmitter(t, clk)
	lm.blocks.now = clk.now
	demoteSite(t, lm)
	held, err := openHTTPS(t, a, src, 10)
	if len(held) != 4 {
		t.Fatalf("%d sessions admitted at first, want 4", len(held))
	}
	le := asLimitError(t, err)
	if le.Scope != scopeSource.String() || le.Busy() || le.RetryAfter() < time.Second {
		t.Fatalf("refusal %+v, want one with the source's own Retry-After", le)
	}
	if r := repReasons(lm, "198.51.100.5", trackProbe); len(r) != 0 {
		t.Fatalf("an allowance refusal scored: %v", r)
	}
	for range 5 {
		mustAdmit(t, a, src) // WebSocket pipes are not HTTPS sessions
	}
	authorizeClaimToBe(held[0])
	if more, _ := openHTTPS(t, a, src, 100); len(more) != 0 {
		t.Fatalf("a CLAIMTOBE authorization raised the allowance: %d more admitted", len(more))
	}

	var authed []*pipeTicket
	allowance := 4
	for _, want := range []int{8, 16, 32, 64, 64} {
		last := held[len(held)-1]
		authorizeReal(last)
		authed = append(authed, last)
		more, _ := openHTTPS(t, a, src, 100)
		held = append(held, more...)
		if len(held) != want {
			t.Fatalf("after an authorization from an allowance of %d, %d sessions held, want %d", allowance, len(held), want)
		}
		allowance = want
	}
	if known(lm, "198.51.100.5") {
		t.Fatal("setup: five authorizations against ten lockouts learned the block again")
	}

	// A session closed by the probation before it was authorized: the
	// allowance falls to 4 more than the 5 held authorized.
	a.expired(&ticketedPipe{ticket: held[1]})
	for _, tk := range held {
		if !slices.Contains(authed, tk) {
			tk.Done()
		}
	}
	more, _ := openHTTPS(t, a, src, 100)
	if len(more) != 4 {
		t.Fatalf("%d more admitted after a probation close with 5 held, want 4 (allowance 9)", len(more))
	}
	for _, tk := range more {
		tk.Done()
	}
	// Quiet hours never take it below that.
	clk.advance(3 * time.Hour)
	more, _ = openHTTPS(t, a, src, 100)
	if len(more) != 4 {
		t.Fatalf("%d more admitted three quiet hours on, want 4: the allowance decayed below 4 more than those held authorized", len(more))
	}
	// Above it, it halves: one more authorization takes it to 18, and a
	// quiet hour to the floor of 10.
	authorizeReal(more[0])
	clk.advance(time.Hour)
	if again, _ := openHTTPS(t, a, src, 100); len(again) != 1 {
		t.Fatalf("%d more admitted with 9 held and the allowance at 10, want 1", len(again))
	}
	// An expiry never raises it, even from below the floor.
	a.mu.Lock()
	h0 := a.https[keyIn(lm.policy().def, netip.MustParseAddr("198.51.100.5"))]
	h0.limit = 5
	a.mu.Unlock()
	a.expired(&ticketedPipe{ticket: more[1]})
	a.mu.Lock()
	got := h0.limit
	a.mu.Unlock()
	if got != 5 {
		t.Fatalf("an expiry moved an allowance of 5 to %d", got)
	}

	// The first-bytes deadline does the same.
	authorizeReal(more[1])
	silent, err := openHTTPS(t, a, "198.51.100.6:1", 1)
	if err != nil {
		t.Fatal(err)
	}
	// The first-bytes deadline tells Silent, then Expired, as the carrier
	// listener does.
	a.silent(&ticketedPipe{ticket: silent[0]})
	a.expired(&ticketedPipe{ticket: silent[0]})
	a.mu.Lock()
	h := a.https[keyIn(lm.policy().def, netip.MustParseAddr("198.51.100.6"))]
	a.mu.Unlock()
	if h == nil || h.limit != httpsStartAllowance {
		t.Fatalf("after a first-bytes close the allowance is %+v, want %d", h, httpsStartAllowance)
	}
	silent[0].Done()
}

// A source in a known block is held to nothing of its own while the HTTPS
// session limit is under three quarters full: a site behind one proxy may
// use idle capacity. Past that it may hold a fair share among the known
// sources holding sessions, never less than its class's cap; a refusal is
// logged.
func TestHTTPSAllowanceKnownBlock(t *testing.T) {
	clk := newFakeClock()
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPending = 0
	l.Default.MaxPendingClass = 0
	lm, _, lc := newRepLimiter(t, l)
	a := newPipeAdmitter(lm, 0, true)
	a.now = clk.now
	a.setCaps(0, 512)
	makeKnown(lm, "198.51.100.1")
	makeKnown(lm, "203.0.113.1")
	held, err := openHTTPS(t, a, "198.51.100.7:1", 300)
	if len(held) != 300 {
		t.Fatalf("a known site behind one proxy got %d of 300 HTTPS sessions with the limit idle: %v", len(held), err)
	}
	other, _ := openHTTPS(t, a, "203.0.113.7:1", 200)
	if len(other) != 200 {
		t.Fatalf("a second known site got %d of 200: its share is half the limit", len(other))
	}
	_, err = a.admitHTTPS("198.51.100.7:2")
	if le := asLimitError(t, err); le.Scope != scopeSource.String() || le.RetryAfter() < time.Second {
		t.Fatalf("the first site, over its half of a limit past three quarters, got %v", err)
	}
	if n := lc.count("HTTPS carrier session refused to a source in a known block: the HTTPS session limit is three quarters full and the source holds its fair share"); n != 1 {
		t.Fatalf("%d warnings, want 1", n)
	}
	_, _ = a.admitHTTPS("198.51.100.7:3")
	if n := lc.count("HTTPS carrier session refused to a source in a known block: the HTTPS session limit is three quarters full and the source holds its fair share"); n != 1 {
		t.Fatalf("%d warnings within the minute, want 1", n)
	}
	for _, tk := range held[:250] {
		tk.Done()
	}
	if _, err := a.admitHTTPS("198.51.100.7:4"); err != nil {
		t.Fatalf("refused below three quarters full: %v", err)
	}
}

// Under pressure on the HTTPS session limit, the unknown tier holds at most
// its slice; the refusal takes its Retry-After from the HTTPS session
// limit's schedule.
func TestUnknownSliceOfHTTPSSessions(t *testing.T) {
	clk := newFakeClock()
	a, lm := httpsAdmitter(t, clk)
	a.setCaps(0, 100)
	makeKnown(lm, knownSiteIP(0))
	for i := range 70 {
		if _, err := a.admitHTTPS(knownSiteIP(i) + ":1"); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	var refusal error
	for i := range 40 {
		if _, err := a.admitHTTPS(unknownIP(i, true) + ":1"); err != nil {
			refusal = err
			break
		}
		n++
	}
	if n != 15 {
		t.Fatalf("%d unknown HTTPS sessions beside 70 known, want 15", n)
	}
	le := asLimitError(t, refusal)
	if le.Scope != scopeTier.String() || le.RetryAfter() < time.Second {
		t.Fatalf("refusal %+v", le)
	}
	if _, https := a.unknownHeld(); https != 15 {
		t.Fatalf("unknown HTTPS sessions counted %d", https)
	}
}

// The HTTPS carrier mounted on the listener admits through the HTTPS
// allowance.
func TestHTTPSCarrierAdmitsThroughTheAllowance(t *testing.T) {
	srv, _, err := asnServer(t, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	cfg := srv.httpCarrierConfig(wscarrier.Admission{Admit: srv.pipes.admit})
	tk, err := cfg.Admission.Admit("203.0.113.9:1")
	if err != nil {
		t.Fatal(err)
	}
	if !tk.(*pipeTicket).https {
		t.Fatal("the HTTPS carrier's sessions are not admitted as HTTPS sessions")
	}
}
