package httpcarrier

import (
	"sync"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// strictTicket fails the test on a release of bytes it does not hold.
type strictTicket struct {
	t      *testing.T
	mu     sync.Mutex
	held   int64
	closed bool
	over   int64
}

func (b *strictTicket) Reserve(n int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.held += int64(n)
	}
	return nil
}

func (b *strictTicket) Release(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.held -= int64(n)
	if b.held < 0 {
		b.over += -b.held
		b.held = 0
	}
}
func (b *strictTicket) Authorized() { b.mu.Lock(); b.closed = true; b.mu.Unlock() }
func (b *strictTicket) Done()       { b.mu.Lock(); b.closed = true; b.mu.Unlock() }

// Data both ways over an unauthorized session never releases more
// than it reserved, and nothing is left once both sides drained.
func TestSessionBudgetNeverOverReleases(t *testing.T) {
	b := &strictTicket{t: t}
	ts := startServer(t, serverOpts{admit: func(string) (wscarrier.Ticket, error) { return b, nil }})
	c := dial(t, ts, DialConfig{Hold: time.Second})
	s := ts.accept(t)
	go echo(s)
	for range 4 {
		roundTrip(t, c, randomBytes(2, 300<<10), 30*time.Second)
	}
	eventually(t, 10*time.Second, "nothing held after the round trips", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.held == 0
	})
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.over != 0 {
		t.Fatalf("released %d bytes more than reserved", b.over)
	}
}
