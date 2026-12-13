package ccbserver

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/htcondor/cedar/message"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/cedar/stream"
)

// strictCedarBudget fails on a release of bytes it does not hold.
type strictCedarBudget struct {
	mu         sync.Mutex
	held, peak int64
	over       int64
}

func (b *strictCedarBudget) Reserve(n int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held += int64(n)
	b.peak = max(b.peak, b.held)
	return nil
}

func (b *strictCedarBudget) Release(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held -= int64(n)
	if b.held < 0 {
		b.over -= b.held
		b.held = 0
	}
}

func (b *strictCedarBudget) state() (int64, int64, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.held, b.peak, b.over
}

// cedar v0.7.26's budget path, on the paths the e2e tests do not
// reach -- a HandshakeDeadline close mid-message, and a raw command whose
// handler keeps the connection -- returns exactly what it reserved.
func TestCedarBudgetDeadlineAndRaw(t *testing.T) {
	b := &strictCedarBudget{}
	cs := cedarserver.New(claimSec())
	cs.HandshakeDeadline = 300 * time.Millisecond
	cs.ReceiveBudget = func(net.Conn) stream.ReceiveBudget { return b }
	inHandler := make(chan struct{}, 1)
	release := make(chan struct{})
	cs.HandleRaw(60099, func(ctx context.Context, c *cedarserver.Conn) error {
		inHandler <- struct{}{}
		<-release
		return nil
	})
	serve := func() net.Conn {
		cli, srv := net.Pipe()
		go func() { _ = cs.ServeConn(context.Background(), srv) }()
		t.Cleanup(func() { _ = cli.Close() })
		return cli
	}

	// Deadline: half a 64 KiB frame, then silence.
	c := serve()
	fr := make([]byte, 5+32<<10)
	binary.BigEndian.PutUint32(fr[1:5], 64<<10)
	go func() { _, _ = c.Write(fr) }()
	waitUntil(t, "the partial frame to be reserved", func() bool { h, _, _ := b.state(); return h > 0 })
	waitUntil(t, "the deadline close to return everything", func() bool { h, _, _ := b.state(); return h == 0 })

	// Raw command: reserved while read, returned before the handler runs.
	c = serve()
	go func() {
		m := message.NewMessageForStream(stream.NewStream(c))
		_ = m.PutInt(context.Background(), 60099)
		_ = m.FinishMessage(context.Background())
	}()
	select {
	case <-inHandler:
	case <-time.After(5 * time.Second):
		t.Fatal("the raw handler never ran")
	}
	if h, _, _ := b.state(); h != 0 {
		t.Errorf("%d bytes still reserved inside a raw handler", h)
	}
	close(release)
	if _, peak, over := b.state(); over != 0 || peak == 0 {
		t.Errorf("peak %d, over-released %d", peak, over)
	}
}
