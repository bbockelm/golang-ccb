package httpcarrier

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// budgetServer is a Server with an authorized-session budget of budget,
// never served.
func budgetServer(t *testing.T, budget int64) *Server {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	return Handler(ServerConfig{Admission: wscarrier.Admission{Done: done}, AuthorizedBudget: budget})
}

// The window for authorized sessions is the full window up to half the
// budget, shrinks in proportion over the rest, and is MinAuthorizedWindow at
// the budget and past it. Off, it is always the full window.
func TestAuthorizedWindowShrinks(t *testing.T) {
	const budget = 64 << 20
	s := budgetServer(t, budget)
	for _, tc := range []struct {
		held int64
		want uint64
	}{
		{0, DefaultWindow},
		{budget / 2, DefaultWindow},
		{budget * 3 / 4, (DefaultWindow + MinAuthorizedWindow) / 2},
		{budget, MinAuthorizedWindow},
		{2 * budget, MinAuthorizedWindow},
	} {
		s.authHeld.Store(tc.held)
		if got := s.AuthorizedWindow(); got != tc.want {
			t.Errorf("holding %d of %d: window %d, want %d", tc.held, budget, got, tc.want)
		}
	}
	off := budgetServer(t, -1)
	off.authHeld.Store(1 << 40)
	if off.AuthorizedWindow() != DefaultWindow {
		t.Error("with the budget off the window shrank")
	}
	if def := budgetServer(t, 0); def.authBudget != DefaultAuthorizedBudget {
		t.Errorf("default budget %d", def.authBudget)
	}
}

// A shrunk window never takes back room the peer was given: the receive
// limit only grows, and data up to the old limit is still taken. Writes are
// held to the shrunk window. What the pipe holds counts against the budget
// until it is read or acknowledged, or the session ends.
func TestShrunkWindowKeepsAdvertisedRoom(t *testing.T) {
	var held atomic.Int64
	var capW atomic.Uint64
	capW.Store(1 << 20)
	p := newPipe(DefaultWindow, 1<<30, sessionAddr{"l"}, sessionAddr{"r"})
	p.useBudget(authAccount{&held}, capW.Load)
	if lim := p.ackState().limit; lim != 1<<20 {
		t.Fatalf("limit %d, want the capped window", lim)
	}
	if err := p.onData(0, make([]byte, 512<<10)); err != nil {
		t.Fatal(err)
	}
	capW.Store(256 << 10)
	if lim := p.ackState().limit; lim != 1<<20 {
		t.Fatalf("limit %d after the window shrank, want the 1 MiB already given", lim)
	}
	if err := p.onData(512<<10, make([]byte, 512<<10)); err != nil {
		t.Fatal(err)
	}
	if p.rrecvd != 1<<20 || held.Load() != 1<<20 {
		t.Fatalf("received %d, held %d; the peer's data up to the old limit was dropped", p.rrecvd, held.Load())
	}
	if _, err := io.ReadFull(p, make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if held.Load() != 0 {
		t.Fatalf("%d held after everything was read", held.Load())
	}
	if lim := p.ackState().limit; lim != 1<<20+256<<10 {
		t.Fatalf("limit %d, want what was read plus the shrunk window", lim)
	}

	_ = p.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	n, err := p.Write(make([]byte, 1<<20))
	var ne interface{ Timeout() bool }
	if n != 256<<10 || !errors.As(err, &ne) {
		t.Fatalf("wrote %d (%v) into a 256 KiB window", n, err)
	}
	if held.Load() != 256<<10 {
		t.Fatalf("%d held with 256 KiB unacknowledged", held.Load())
	}
	p.dropBudget()
	if held.Load() != 0 {
		t.Fatalf("%d held after the session ended", held.Load())
	}
}

// Over a real session authorized by its token, what the broker side holds
// counts toward the budget and shrinks the window; reading it gives it back.
func TestAuthorizedSessionsCountTowardTheBudget(t *testing.T) {
	ts := startServer(t, serverOpts{authorizedBudget: 1 << 20,
		verify: func(context.Context, string) (string, error) { return "node", nil }})
	c := dial(t, ts, DialConfig{Token: "good", Hold: time.Second})
	s := ts.accept(t)
	if _, err := c.Write(make([]byte, 900<<10)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "900 KiB unread to count", func() bool { return ts.srv.AuthorizedBytes() >= 900<<10 })
	if w := ts.srv.AuthorizedWindow(); w >= DefaultWindow {
		t.Fatalf("window %d with the budget nearly full", w)
	}
	if _, err := io.ReadFull(s, make([]byte, 900<<10)); err != nil {
		t.Fatal(err)
	}
	if b := ts.srv.AuthorizedBytes(); b != 0 {
		t.Fatalf("%d bytes count after the broker read everything", b)
	}
	if ts.srv.AuthorizedWindow() != DefaultWindow {
		t.Fatal("the window did not recover")
	}
}
