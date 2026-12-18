package ccbserver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/carrier"
)

// These restart an inside broker's outside broker, over a carrier in memory,
// on synctest's clock: the carrier drops, no new one can be opened for a
// while (the new pod starting, then waiting for its readiness check), and
// then one can. They measure how long the inside broker takes to register
// again once it could.

// restartOutage is how long the outside broker is away. htc-fleet-ccb's
// replacement listened 15 s after the old one went, and an ingress routes to it
// only after its first readiness check, up to 30 s later.
const restartOutage = 30 * time.Second

// restartRig is an inside broker registered with an outside one over a
// carrier made of memPipes.
type restartRig struct {
	t      *testing.T
	inside *Server
	log    *logCatcher
	down   atomic.Bool

	mu    sync.Mutex
	pipes []*droppablePipe
}

func newRestartRig(t *testing.T, reconnect time.Duration) *restartRig {
	t.Helper()
	r := &restartRig{t: t, log: &logCatcher{}}
	ctx, cancel := context.WithCancel(context.Background())
	var serving sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		r.dropAll()
		serving.Wait()
	})

	outside, err := New(Config{PublicAddress: "broker.test:9618", Security: plaintextSec(), Logger: slog.New(&logCatcher{})})
	if err != nil {
		t.Fatal(err)
	}
	pipes := &pipeListener{pipes: make(chan net.Conn), NoTCP: proxytest.NewNoTCP()}
	ml := carrier.NewMuxListener(pipes)
	t.Cleanup(func() { _ = ml.Close(); _ = pipes.Close() })
	serving.Go(func() { _ = outside.Serve(ctx, ml) })

	const hop = "wss://broker.test/ccb/tunnel"
	r.inside, err = New(Config{
		PublicAddress:          "inside.test:9618",
		Security:               plaintextSec(),
		Logger:                 slog.New(r.log),
		CarrierUnauthenticated: true,
		Upstream: &UpstreamConfig{
			BrokerAddrs:       []string{hop},
			Security:          plaintextSec(),
			ReconnectInterval: reconnect,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.inside.carrierFor(hop).src = carrier.Dialing("test", func(ctx context.Context) (net.Conn, error) {
		if r.down.Load() {
			return nil, errors.New("503 Service Unavailable: no endpoint ready")
		}
		near, far := newMemPipe()
		p := &droppablePipe{memPipe: near}
		r.mu.Lock()
		r.pipes = append(r.pipes, p)
		r.mu.Unlock()
		select {
		case pipes.pipes <- far:
			return p, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	idle := &pipeListener{pipes: make(chan net.Conn), NoTCP: proxytest.NewNoTCP()}
	t.Cleanup(func() { _ = idle.Close() })
	serving.Go(func() { _ = r.inside.Serve(ctx, idle) })
	r.waitLogged("inside CCB registered upstream", 1)
	return r
}

// restart takes the outside broker away for outage and brings it back, and
// returns how long the inside broker then took to register again.
func (r *restartRig) restart(outage time.Duration) time.Duration {
	r.t.Helper()
	resumed := len(r.log.linesWith("upstream registration resumed"))
	r.down.Store(true)
	r.dropAll()
	r.waitLogged("upstream registration dropped; reconnecting", resumed+1)
	time.Sleep(outage)
	r.down.Store(false)
	back := time.Now()
	r.waitLogged("upstream registration resumed", resumed+1)
	return time.Since(back)
}

func (r *restartRig) dropAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.pipes {
		p.drop()
	}
	r.pipes = nil
}

// waitLogged waits until the inside broker has logged msg n times.
func (r *restartRig) waitLogged(msg string, n int) {
	r.t.Helper()
	l := r.log
	for {
		l.mu.Lock()
		count := 0
		for _, m := range l.msgs {
			if m == msg {
				count++
			}
		}
		if count >= n {
			l.mu.Unlock()
			return
		}
		if l.changed == nil {
			l.changed = make(chan struct{})
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-changed:
		case <-time.After(10 * time.Minute):
			l.dump(r.t, "the inside broker")
			r.t.Fatalf("%q was not logged %d times", msg, n)
		}
	}
}

// droppablePipe is the inside end of a carrier pipe whose streams end when it
// is dropped, as a WebSocket's yamux streams do when the WebSocket closes.
type droppablePipe struct {
	*memPipe
	mu      sync.Mutex
	streams []carrier.Stream
}

func (p *droppablePipe) OpenStream(ctx context.Context) (carrier.Stream, error) {
	s, err := p.memPipe.OpenStream(ctx)
	if err == nil {
		p.mu.Lock()
		p.streams = append(p.streams, s)
		p.mu.Unlock()
	}
	return s, err
}

func (p *droppablePipe) drop() {
	_ = p.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.streams {
		_ = s.Close()
	}
}

// TestCarrierUpstreamReturnsSoonAfterItsBrokerRestarts: with the default
// interval, an inside broker whose upstream comes back after a restart
// registers again within carrierReconnectInterval, every time.
func TestCarrierUpstreamReturnsSoonAfterItsBrokerRestarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRestartRig(t, 0)
		var took []time.Duration
		for range 20 {
			took = append(took, r.restart(restartOutage))
		}
		t.Logf("back after %v", took)
		// The watcher samples the registration every hopPollInterval.
		if worst := slices.Max(took); worst > carrierReconnectInterval+hopPollInterval {
			t.Fatalf("registered again %v after the broker came back, want at most %v", worst, carrierReconnectInterval)
		}
	})
}

// TestCarrierUpstreamWithCedarsIntervalIsSlow is the behaviour the default
// replaces: with cedar's 60 s interval, registering again after a 30 s
// restart takes longer than carrierReconnectInterval at least once in 20
// restarts. (Each restart has about a one-in-three chance of being that
// quick, so all 20 are with a probability below one in a billion.)
func TestCarrierUpstreamWithCedarsIntervalIsSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRestartRig(t, 60*time.Second)
		var took []time.Duration
		for range 20 {
			took = append(took, r.restart(restartOutage))
		}
		t.Logf("back after %v", took)
		if worst := slices.Max(took); worst <= carrierReconnectInterval+hopPollInterval {
			t.Fatalf("every registration was back within %v; the default makes no difference", worst)
		}
	})
}
