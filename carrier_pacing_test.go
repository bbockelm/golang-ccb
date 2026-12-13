package ccbserver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// scriptedDials is a pipe source whose dials fail with the errors given, in
// order, recording when each was made.
type scriptedDials struct {
	mu    sync.Mutex
	errs  []error
	times []time.Time
}

func (s *scriptedDials) dial(context.Context) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.times = append(s.times, time.Now())
	err := errors.New("refused")
	if len(s.errs) > 0 {
		err, s.errs = s.errs[0], s.errs[1:]
	}
	return nil, err
}

func (s *scriptedDials) at(i int) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.times[i]
}

func (s *scriptedDials) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.times)
}

func pacedClient(s *scriptedDials) *carrierClient {
	return &carrierClient{
		ref: carrierRef{scheme: "ws", url: "wss://broker.example/ccb/tunnel"},
		log: slog.New(slog.DiscardHandler),
		src: carrier.Dialing("test", s.dial),
	}
}

func brokerBusy(d time.Duration) error {
	return &wscarrier.DialError{URL: "wss://broker.example/ccb/tunnel", StatusCode: http.StatusServiceUnavailable,
		FromBroker: true, RetryAfter: d, Err: errors.New("503")}
}

// After the broker refuses a dial with a Retry-After, the carrier dials no
// new pipe until it has passed -- and no more than half as long again --
// whether the refusal came from the WebSocket or the HTTPS carrier; a 503
// from something in the path does not hold it back.
func TestCarrierWaitsOutTheBrokersRetryAfter(t *testing.T) {
	refusals := []struct {
		name string
		err  error
	}{
		{"websocket", brokerBusy(30 * time.Second)},
		{"https", &httpcarrier.StatusError{StatusCode: http.StatusServiceUnavailable, FromBroker: true, RetryAfter: 30 * time.Second}},
	}
	for _, r := range refusals {
		t.Run(r.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &scriptedDials{errs: []error{r.err}}
				c := pacedClient(s)
				if _, err := c.session(t.Context()); err == nil {
					t.Fatal("a refused dial established a session")
				}
				if _, err := c.session(t.Context()); err == nil {
					t.Fatal("the second dial established a session")
				}
				gap := s.at(1).Sub(s.at(0))
				if gap < 30*time.Second || gap > 45*time.Second {
					t.Fatalf("redialled %v after a Retry-After of 30s, want 30s to 45s", gap)
				}
				// The second refusal named no wait: the third dial is at once.
				before := time.Now()
				_, _ = c.session(t.Context())
				if d := s.at(2).Sub(before); d != 0 {
					t.Fatalf("waited %v with no Retry-After outstanding", d)
				}
			})
		})
	}
	t.Run("a proxy's 503", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			proxy := &wscarrier.DialError{StatusCode: http.StatusServiceUnavailable, RetryAfter: time.Hour, Err: errors.New("503")}
			s := &scriptedDials{errs: []error{proxy}}
			c := pacedClient(s)
			_, _ = c.session(t.Context())
			before := time.Now()
			_, _ = c.session(t.Context())
			if d := s.at(1).Sub(before); d != 0 {
				t.Fatalf("waited %v on a Retry-After the broker did not send", d)
			}
		})
	})
}

// A caller whose context ends during the wait gets an error, and no dial is
// made.
func TestCarrierPacingRespectsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &scriptedDials{errs: []error{brokerBusy(time.Minute)}}
		c := pacedClient(s)
		_, _ = c.session(t.Context())
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := c.session(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("session = %v, want the context's deadline", err)
		}
		if d := time.Since(start); d != 5*time.Second {
			t.Fatalf("returned after %v, want at the context's 5s", d)
		}
		if n := s.count(); n != 1 {
			t.Fatalf("%d dials, want only the refused one", n)
		}
	})
}

// failedPipe is a pipe that failed on a refusal carrying a Retry-After, as an
// HTTPS carrier session whose requests the broker refused does.
type failedPipe struct {
	net.Conn
	ask time.Duration
}

func (p failedPipe) BrokerRetryAfter() time.Duration { return p.ask }

// A session whose pipe failed on the broker's Retry-After holds back the
// next dial as a refused dial does.
func TestCarrierRemembersAFailedPipesRetryAfter(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	md, err := carrier.NewMuxDialer(a)
	if err != nil {
		t.Fatal(err)
	}
	_ = md.Close()
	c := pacedClient(&scriptedDials{})
	c.md, c.lastPipe = md, failedPipe{Conn: a, ask: 2 * time.Minute}
	before := time.Now()
	if got, err := c.liveSession(); got != nil || err != nil {
		t.Fatalf("liveSession = %v, %v for a dead session", got, err)
	}
	c.paceMu.Lock()
	wait := c.notBefore.Sub(before)
	c.paceMu.Unlock()
	if wait < 2*time.Minute || wait > 3*time.Minute+time.Second {
		t.Fatalf("the next dial is held back %v, want 2m to 3m", wait)
	}
}

// A refusal says how long to wait: a lockout until it ends, a rate limit
// until its bucket admits, and a cap that it is busy.
func TestLimitErrorRetryAfter(t *testing.T) {
	const src = "198.51.100.7"
	l := lockoutLimits(BanEnforce)
	l.Default.Connect = Rate{PerSecond: 0.1, Burst: 1}
	l.Default.MaxPending = 1
	a, lm, _ := newAdmitter(t, l, 0)

	tk := mustAdmit(t, a, src+":1")
	_, err := a.admit("198.51.100.8:1") // another source: its own buckets
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.admit(src + ":2")
	if !wscarrier.Busy(err) {
		t.Fatalf("a refusal at the pending cap (%v) is not busy", err)
	}
	tk.Done()
	_, err = a.admit(src + ":3")
	var le *LimitError
	if !errors.As(err, &le) || le.What != string(kindConnect) {
		t.Fatalf("admit = %v, want the connect rate", err)
	}
	if wscarrier.Busy(err) {
		t.Fatal("a rate refusal is busy")
	}
	if d := wscarrier.RetryAfterOf(err); d < 9*time.Second || d > 10*time.Second {
		t.Fatalf("a rate of 0.1/s asks for %v, want about 10s", d)
	}

	lockOut(t, lm, "203.0.113.5")
	_, err = a.admit("203.0.113.5:1")
	if d := wscarrier.RetryAfterOf(err); d < DefaultProbeLockout.BanTime-time.Minute || d > DefaultProbeLockout.BanTime {
		t.Fatalf("a lockout of %v asks for %v", DefaultProbeLockout.BanTime, d)
	}
	if wscarrier.Busy(err) {
		t.Fatal("a lockout refusal is busy")
	}
}
