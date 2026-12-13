package ccbserver

import (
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

// An unknown source starts with an allowance of 4 HTTPS sessions, which
// doubles with each of its sessions authorized, up to its class's cap of 64;
// halves for each hour with none authorized; and starts again when a
// session is closed for not being authorized in time. Refusals over it are
// told a time on the source's own schedule, and never score. WebSocket pipes
// are not counted.
func TestHTTPSAllowanceSlowStart(t *testing.T) {
	const src = "203.0.113.5:1"
	clk := newFakeClock()
	a, lm := httpsAdmitter(t, clk)
	held, err := openHTTPS(t, a, src, 10)
	if len(held) != 4 {
		t.Fatalf("%d sessions admitted at first, want 4", len(held))
	}
	le := asLimitError(t, err)
	if le.Scope != scopeSource.String() || le.Busy() || le.RetryAfter() < time.Second {
		t.Fatalf("refusal %+v, want one with the source's own Retry-After", le)
	}
	if r := repReasons(lm, "203.0.113.5", trackProbe); len(r) != 0 {
		t.Fatalf("an allowance refusal scored: %v", r)
	}
	for range 5 {
		mustAdmit(t, a, src) // WebSocket pipes are not HTTPS sessions
	}

	allowance := 4
	for _, want := range []int{8, 16, 32, 64, 64} {
		authorizeClaimToBe(held[len(held)-1])
		more, _ := openHTTPS(t, a, src, 100)
		held = append(held, more...)
		if len(held) != want {
			t.Fatalf("after an authorization from an allowance of %d, %d sessions held, want %d", allowance, len(held), want)
		}
		allowance = want
	}
	if known(lm, "203.0.113.5") {
		t.Fatal("a CLAIMTOBE authorization made the block known")
	}

	// Quiet for an hour: halved. Sessions already held stay.
	for _, tk := range held[32:] {
		tk.Done()
	}
	held = held[:32]
	clk.advance(time.Hour)
	if more, _ := openHTTPS(t, a, src, 100); len(more) != 0 {
		t.Fatalf("%d more sessions admitted with 32 held and the allowance halved to 32", len(more))
	}
	for _, tk := range held[8:] {
		tk.Done()
	}
	held = held[:8]
	clk.advance(2 * time.Hour)
	if more, _ := openHTTPS(t, a, src, 100); len(more) != 0 {
		t.Fatalf("%d more sessions admitted three hours on (allowance 8, 8 held)", len(more))
	}

	// A session closed by the probation, not authorized: back to 4.
	expiring := held[0]
	held = held[1:]
	a.expired(&ticketedPipe{ticket: expiring})
	expiring.Done()
	for _, tk := range held[3:] {
		tk.Done()
	}
	held = held[:3]
	if more, _ := openHTTPS(t, a, src, 100); len(more) != 1 {
		t.Fatalf("%d more admitted after a probation close with 3 held, want 1 (allowance 4)", len(more))
	}

	// The first-bytes deadline does the same.
	clk.advance(time.Minute)
	authorizeClaimToBe(held[0])
	silent, _ := openHTTPS(t, a, "203.0.113.5:2", 1)
	a.silent(&ticketedPipe{ticket: silent[0]})
	silent[0].Done()
	if more, _ := openHTTPS(t, a, src, 100); len(more) != 0 {
		t.Fatalf("%d more admitted after a first-bytes close, want none (4 held)", len(more))
	}
}

// A source in a known block may hold its class's cap from the start.
func TestHTTPSAllowanceKnownBlock(t *testing.T) {
	clk := newFakeClock()
	a, lm := httpsAdmitter(t, clk)
	makeKnown(lm, "198.51.100.1")
	held, err := openHTTPS(t, a, "198.51.100.7:1", 100)
	if len(held) != DefaultHTTPSSessions || err == nil {
		t.Fatalf("%d sessions from a known block, want the cap of %d", len(held), DefaultHTTPSSessions)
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
