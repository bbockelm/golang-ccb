package httpcarrier

import (
	"io"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
)

// yamuxConfig mirrors transport/carrier's: the write timeout, which is also how
// long a keepalive ping waits for its answer, is no longer than the interval.
func yamuxConfig(keepalive time.Duration) *yamux.Config {
	c := yamux.DefaultConfig()
	c.LogOutput = io.Discard
	c.KeepAliveInterval = keepalive
	if c.ConnectionWriteTimeout > keepalive {
		c.ConnectionWriteTimeout = keepalive
	}
	return c
}

// keepaliveScale shrinks the production timings by a constant factor, keeping
// their ratios: a 25 s hold, a 2 s streaming probe and a 1 s buffering
// threshold against yamux's keepalive and ping wait.
const keepaliveScale = 5

// Through a proxy that buffers responses, downstream bytes wait for the poll
// they ride in to end. A keepalive ping answered inside a full streamed hold
// would outlive its ping wait and kill the session. Until a response shows the
// path streams, polls are held only for the short probe, and once buffering is
// seen they end as soon as there is data, so the session survives -- through
// the first polls of a session and through every later return to streaming.
func TestYamuxKeepaliveSurvivesABufferingPath(t *testing.T) {
	for _, tc := range []struct {
		name      string
		keepalive time.Duration // production value; the ping wait is min(this, 10 s)
		retry     time.Duration // the return to streaming, scaled; 0 keeps the default
		run       time.Duration // how long to watch, scaled
	}{
		{"keepalive 10s", 10 * time.Second, 0, 15 * time.Second},
		{"keepalive 20s with returns to streaming", 20 * time.Second, 3 * time.Second, 45 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := startServer(t, serverOpts{tls: true})
			proxy, siteTLS := interceptingProxy(t, ts, proxytest.HTTPOptions{Buffer: true})
			c := dial(t, ts, DialConfig{
				TLS:             siteTLS,
				Proxy:           proxy.ProxyFunc(),
				Hold:            DefaultHold / keepaliveScale,
				probeHold:       probeStreamHold / keepaliveScale,
				bufferDetectMin: bufferDetectMin / keepaliveScale,
				bufferedRetry:   tc.retry,
			})
			sc := ts.accept(t)
			cfg := yamuxConfig(tc.keepalive / keepaliveScale)
			cfg.ConnectionWriteTimeout = min(cfg.ConnectionWriteTimeout, 10*time.Second/keepaliveScale)
			cs, err := yamux.Client(c, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cs.Close() }()
			ss, err := yamux.Server(sc, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ss.Close() }()
			began := time.Now()
			select {
			case <-cs.CloseChan():
				t.Fatalf("the client's yamux session died after %s: a keepalive answer waited out its ping", time.Since(began).Round(100*time.Millisecond))
			case <-ss.CloseChan():
				t.Fatalf("the broker's yamux session died after %s", time.Since(began).Round(100*time.Millisecond))
			case <-time.After(tc.run):
			}
			if !asClient(t, c).buffered.Load() {
				t.Error("the client never noticed the path buffers")
			}
		})
	}
}
