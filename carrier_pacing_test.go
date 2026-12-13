package ccbserver

import (
	"context"
	"errors"
	"fmt"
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
// new pipe until it has passed -- and no more than a tenth as long again --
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
				if gap < 30*time.Second || gap > 33*time.Second {
					t.Fatalf("redialled %v after a Retry-After of 30s, want 30s to 33s", gap)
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

// A caller whose deadline falls before the broker's time is told at once,
// without a dial; one whose context ends while it waits is told then; and a
// caller waiting holds nothing another caller needs.
func TestCarrierPacingRespectsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &scriptedDials{errs: []error{brokerBusy(time.Minute)}}
		c := pacedClient(s)
		_, _ = c.session(t.Context())

		// A waits, with no deadline.
		aDone := make(chan error, 1)
		go func() {
			_, err := c.session(t.Context())
			aDone <- err
		}()
		synctest.Wait()

		// B's deadline is before the broker's time: told at once.
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := c.session(ctx)
		var pe *PacedError
		if !errors.As(err, &pe) || pe.Err != nil {
			t.Fatalf("session = %v, want a PacedError at once", err)
		}
		if d := time.Since(start); d != 0 {
			t.Fatalf("returned after %v, want at once", d)
		}
		if pe.NotBefore.Before(start.Add(time.Minute)) {
			t.Fatalf("PacedError names %v, before the broker's time", pe.NotBefore)
		}

		// C's context is cancelled while it waits.
		cctx, ccancel := context.WithCancel(t.Context())
		cDone := make(chan error, 1)
		go func() {
			_, err := c.session(cctx)
			cDone <- err
		}()
		synctest.Wait()
		ccancel()
		if err := <-cDone; !errors.As(err, &pe) || !errors.Is(err, context.Canceled) {
			t.Fatalf("a cancelled wait = %v, want a PacedError wrapping the cancellation", err)
		}
		if n := s.count(); n != 1 {
			t.Fatalf("%d dials before the broker's time, want only the refused one", n)
		}
		// A dials once the time has passed, and is refused as scripted.
		if err := <-aDone; err == nil || errors.As(err, &pe) {
			t.Fatalf("the waiting caller's session = %v, want the dial's refusal", err)
		}
		if n := s.count(); n != 2 {
			t.Fatalf("%d dials after the broker's time, want 2", n)
		}
	})
}

// failedPipe is a pipe that failed on a refusal carrying a Retry-After, as an
// HTTPS carrier session whose requests the broker refused does.
type failedPipe struct {
	net.Conn
	notBefore time.Time
}

func (p failedPipe) BrokerNotBefore() time.Time { return p.notBefore }

// deadSession is a closed session over a pipe that reports nb.
func deadSession(t *testing.T, nb time.Time) (*carrier.MuxDialer, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	md, err := carrier.NewMuxDialer(a)
	if err != nil {
		t.Fatal(err)
	}
	_ = md.Close()
	return md, failedPipe{Conn: a, notBefore: nb}
}

// A session whose pipe failed on the broker's Retry-After holds back the next
// dial until the time the refusal named, counted from the refusal: cedar's
// own reconnect delay before the next dial does not add to it.
func TestCarrierRemembersAFailedPipesRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refusedAt := time.Now()
		md, pipe := deadSession(t, refusedAt.Add(30*time.Second))
		s := &scriptedDials{}
		c := pacedClient(s)
		c.md, c.lastPipe = md, pipe
		time.Sleep(25 * time.Second) // cedar's reconnect delay
		_, _ = c.session(t.Context())
		if at := s.at(0).Sub(refusedAt); at < 30*time.Second || at > 33*time.Second {
			t.Fatalf("first dial %v after a refusal asking 30s, want 30s to 33s", at)
		}
	})
}

// A WebSocket dial that fell back to the HTTPS carrier fails with both
// errors; the broker's Retry-After on either is honoured, the longest when
// both carry one.
func TestCarrierFallbackKeepsTheRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wsErr := &wscarrier.DialError{URL: "wss://broker.example/ccb/tunnel", StatusCode: http.StatusUpgradeRequired,
			FromBroker: true, Err: errors.New("426")}
		httpsErr := &httpcarrier.StatusError{StatusCode: http.StatusServiceUnavailable, FromBroker: true, RetryAfter: 30 * time.Second}
		joined := fmt.Errorf("%w; the HTTPS fallback failed too: %w", wsErr, httpsErr) // as carrier_fallback.go
		s := &scriptedDials{errs: []error{joined}}
		c := pacedClient(s)
		_, _ = c.session(t.Context())
		_, _ = c.session(t.Context())
		if gap := s.at(1).Sub(s.at(0)); gap < 30*time.Second {
			t.Fatalf("redialled %v after the HTTPS fallback was refused with Retry-After 30s", gap)
		}
	})
	both := errors.Join(brokerBusy(10*time.Second), fmt.Errorf("wrapped: %w", brokerBusy(40*time.Second)))
	if d := maxBrokerRetryAfter(both); d != 40*time.Second {
		t.Fatalf("maxBrokerRetryAfter = %v, want the longer 40s", d)
	}
}

// A refusal says how long to wait: a lockout until it ends, a rate limit
// until its bucket admits, and a source's own cap the next time on that
// source's schedule -- not the broker-wide one, which only the listener's
// own limits feed.
func TestLimitErrorRetryAfter(t *testing.T) {
	const src = "198.51.100.7"
	l := lockoutLimits(BanEnforce)
	// Pipes are held to the class's connect rate, not the source's.
	l.Default.ConnectClass = Rate{PerSecond: 0.1, Burst: 2}
	l.Default.MaxPendingPipes = 1
	a, lm, _ := newAdmitter(t, l, 0)
	global := wscarrier.NewSchedule(nil, 100)
	// What a schedule for the pending-pipes cap of 1 tells its first two
	// refusals.
	ref := wscarrier.NewSchedule(nil, 1)
	ref1, ref2 := ref.Refuse(), ref.Refuse()

	tk := mustAdmit(t, a, src+":1")
	if _, err := a.admit("198.51.100.8:1"); err != nil { // another source: its own pending place
		t.Fatal(err)
	}
	_, err := a.admit(src + ":2")
	if wscarrier.Busy(err) {
		t.Fatalf("a refusal at the source's own pending cap (%v) is broker-wide busy", err)
	}
	first := wscarrier.RetryAfterFor(global, err)
	_, err = a.admit(src + ":3")
	second := wscarrier.RetryAfterFor(global, err)
	if first < time.Second || second <= first {
		t.Fatalf("the source's refusals asked for %v then %v, want spread from 1s", first, second)
	}
	if gap, want := second-first, ref2-ref1; gap < want-50*time.Millisecond || gap > want+50*time.Millisecond {
		t.Fatalf("the source's refusals are %v apart, want the %v of a schedule for its pending-pipes cap", gap, want)
	}
	if d := global.RetryAfter(); d != wscarrier.MinRetryAfter {
		t.Fatalf("the source's refusals moved the broker-wide schedule to %v", d)
	}
	tk.Done()
	_, err = a.admit(src + ":4")
	var le *LimitError
	if !errors.As(err, &le) || le.What != string(kindConnect) {
		t.Fatalf("admit = %v, want the connect rate", err)
	}
	if wscarrier.Busy(err) {
		t.Fatal("a rate refusal is busy")
	}
	if d := wscarrier.RetryAfterOf(err); d < 9*time.Second || d > 10*time.Second {
		t.Fatalf("a class rate of 0.1/s asks for %v, want about 10s", d)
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

// One source refused over and over at its own caps -- pending, and pipes not
// yet authorized -- never moves the Retry-After other sources are given.
func TestOneSourceDoesNotSetOthersRetryAfter(t *testing.T) {
	a, _, _ := newAdmitter(t, DefaultLimits(), 2)
	global := wscarrier.NewSchedule(nil, 256)
	const src = "198.51.100.7"
	refused := 0
	var last time.Duration
	for i := range 3000 {
		_, err := a.admit(fmt.Sprintf("%s:%d", src, i+1))
		if err == nil {
			continue // held open: never Done
		}
		refused++
		if wscarrier.Busy(err) {
			t.Fatalf("refusal %d at a per-source cap is broker-wide busy: %v", i, err)
		}
		d := wscarrier.RetryAfterFor(global, err)
		if d < last {
			t.Fatalf("refusal %d asked for %v, less than the one before (%v)", i, d, last)
		}
		last = d
	}
	if refused == 0 {
		t.Fatal("nothing was refused")
	}
	if last <= wscarrier.MinRetryAfter {
		t.Fatalf("after %d refusals at its own cap the source is told %v: not spread on its schedule", refused, last)
	}
	if d := global.RetryAfter(); d != wscarrier.MinRetryAfter {
		t.Fatalf("after one source's %d refusals, another source would be told %v", refused, d)
	}
}

// Refusals on a rate many sources share are told times spread at that rate,
// not all the moment the bucket next admits.
func TestSharedRateRefusalsAreSpread(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.Connect = Rate{}
	l.Default.ConnectClass = Rate{PerSecond: 10, Burst: 1}
	a, _, _ := newAdmitter(t, l, 0)
	mustAdmit(t, a, "198.51.100.1:1")
	var waits []time.Duration
	for i := range 5 {
		_, err := a.admit(fmt.Sprintf("198.51.100.%d:1", i+2))
		if err == nil {
			t.Fatalf("admission %d passed a class rate of 10/s burst 1", i)
		}
		waits = append(waits, wscarrier.RetryAfterOf(err))
	}
	for i := 1; i < len(waits); i++ {
		if gap := waits[i] - waits[i-1]; gap < 90*time.Millisecond || gap > 110*time.Millisecond {
			t.Fatalf("waits %v: refusals not spread a tenth of a second apart", waits)
		}
	}
}

// Refusals of plain TCP connections on a rate many sources share are closed
// at accept and tell no one a Retry-After, so they take no place on that
// rate's spread: a carrier pipe refused on the same rate afterwards is told
// about when the rate next admits.
func TestTCPRefusalsLeaveTheSharedTail(t *testing.T) {
	lim := DefaultLimits()
	lim.Total.Connect = Rate{PerSecond: 10, Burst: 10}
	lm, _, _ := newRepLimiter(t, lim)
	refused := 0
	for i := range 3000 {
		if _, err := lm.admitConn(connFrom(fmt.Sprintf("192.0.2.%d", i%250+1))); err != nil {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("no TCP connection was refused")
	}
	a := newPipeAdmitter(lm, 0, true)
	_, err := a.admit("198.51.100.1:1234")
	var le *LimitError
	if !errors.As(err, &le) {
		t.Fatalf("admit = %v, want a refusal on the shared connect rate", err)
	}
	if d := le.RetryAfter(); d > time.Second {
		t.Fatalf("a carrier pipe refused on a 10/s broker-wide rate after %d TCP refusals is told %v", refused, d)
	}
}
