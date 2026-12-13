package ccbserver

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// isLimit reports whether err is a *LimitError for what.
func isLimit(err error, what limitKind) bool {
	var le *LimitError
	return errors.As(err, &le) && le.What == string(what)
}

// One source opening carrier pipes and dropping them before they are
// authorized, as fast as it can, is refused once its pipe churn is spent.
// With the defaults that is after about DefaultPipeChurn.Burst of them.
func TestOneSourcePipeChurnIsBounded(t *testing.T) {
	a, _, _ := newAdmitter(t, DefaultLimits(), 0)
	const src, n = "198.51.100.7", 20000
	firstRefused := -1
	refused := 0
	for i := range n {
		tk, err := a.admit(fmt.Sprintf("%s:%d", src, i%60000+1))
		if err != nil {
			if !isLimit(err, kindPipeChurn) {
				t.Fatalf("pipe %d refused for something other than its churn: %v", i, err)
			}
			if firstRefused < 0 {
				firstRefused = i
			}
			refused++
			continue
		}
		tk.Done() // closed at once, never authorized
	}
	burst := DefaultPipeChurn.Burst
	if firstRefused < 0 || firstRefused > burst+burst/10 {
		t.Fatalf("first refusal at pipe %d, want about %d (the burst)", firstRefused, burst)
	}
	if refused < n-2*burst {
		t.Fatalf("only %d of %d pipes refused", refused, n)
	}
}

// Pipe churn is spent only by pipes that close before they are authorized:
// a source whose pipes are authorized reconnects as often as it likes. It
// is per source, and a loopback source is exempt.
func TestPipeChurnSpentOnlyByUnauthorizedCloses(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.PipeChurn = Rate{PerSecond: 0.001, Burst: 3}
	a, _, _ := newAdmitter(t, l, 0)

	const good = "198.51.100.8"
	for i := range 100 {
		tk, err := a.admit(fmt.Sprintf("%s:%d", good, i+1))
		if err != nil {
			t.Fatalf("authorized pipe %d refused: %v", i, err)
		}
		tk.Authorized()
		tk.Done()
	}

	const churner = "198.51.100.7"
	for i := range 3 {
		mustAdmit(t, a, fmt.Sprintf("%s:%d", churner, i+1)).Done()
	}
	if _, err := a.admit(churner + ":9"); !isLimit(err, kindPipeChurn) {
		t.Fatalf("a fourth pipe after three unauthorized closes: %v, want a pipe-churn refusal", err)
	}
	// Another source is unaffected, and so is loopback.
	mustAdmit(t, a, "198.51.100.9:1").Done()
	for range 10 {
		mustAdmit(t, a, "127.0.0.1:1").Done()
	}
	if _, err := a.admit(good + ":1"); err != nil {
		t.Fatalf("the source whose pipes were authorized was refused: %v", err)
	}
}

// Pipes admitted together and then closed together, unauthorized, all pay:
// the bucket goes below empty and the source waits for it to refill past
// them.
func TestPipeChurnPipesInFlightAllPay(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.PipeChurn = Rate{PerSecond: 0.001, Burst: 2}
	a, lm, _ := newAdmitter(t, l, 0)
	const src = "198.51.100.7"
	var held []*pipeTicket
	for i := range 5 {
		held = append(held, mustAdmit(t, a, fmt.Sprintf("%s:%d", src, i+1)))
	}
	for _, tk := range held {
		tk.Done()
		tk.Done() // twice: pays once
	}
	lm.mu.Lock()
	b := lm.buckets[bucketKey{kind: kindPipeChurn, scope: scopeSource, class: defaultClassName, source: src}]
	lm.mu.Unlock()
	if b == nil {
		t.Fatal("no pipe-churn bucket for the source")
	}
	if tokens := b.lim.Tokens(); tokens > -2.9 || tokens < -3.1 {
		t.Fatalf("%.2f tokens left after five unauthorized closes from a burst of 2, want -3", tokens)
	}
	if _, err := a.admit(src + ":9"); !isLimit(err, kindPipeChurn) {
		t.Fatalf("admitted with the bucket below empty: %v", err)
	}
}

// Carrier pipes have their own per-source pending cap: a source's pending
// TCP connections do not take a pipe's place, nor its pipes a connection's.
func TestPipesHaveTheirOwnPendingCap(t *testing.T) {
	const src = "198.51.100.7"
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPending = 1
	l.Default.MaxPendingPipes = 3
	a, lm, _ := newAdmitter(t, l, 0)
	hold, err := lm.admitConn(connFrom(src))
	if err != nil {
		t.Fatal(err)
	}
	defer hold()
	for i := range 3 {
		mustAdmit(t, a, fmt.Sprintf("%s:%d", src, i+1))
	}
	if _, err := a.admit(src + ":9"); !isLimit(err, kindPendingPipes) {
		t.Fatalf("a fourth pipe past MaxPendingPipes = 3: %v, want a pending-pipes refusal", err)
	}
	if n := heldFrom(lm, kindPending, src); n != 1 {
		t.Fatalf("%d pending connections held, want only the TCP connection's 1", n)
	}
	if admitted(lm, src) {
		t.Fatal("a second TCP connection was admitted past MaxPending = 1")
	}
}

// A source refused for its pipe churn is told when its bucket next holds a
// token, and its later refusals one token's worth apart (all of a site
// behind one address shares the bucket), up to the schedule's cap. The
// refusal is not Busy: it must not move the broker-wide schedule.
func TestPipeChurnRefusalsAreSpread(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.PipeChurn = Rate{PerSecond: 2, Burst: 3}
	a, _, _ := newAdmitter(t, l, 0)
	const src = "198.51.100.7"
	for i := range 3 {
		mustAdmit(t, a, fmt.Sprintf("%s:%d", src, i+1)).Done()
	}
	var prev time.Duration
	for i := range 30 {
		_, err := a.admit(src + ":9")
		var le *LimitError
		if !errors.As(err, &le) || le.What != string(kindPipeChurn) {
			t.Fatalf("refusal %d: %v, want a pipe-churn refusal", i, err)
		}
		if wscarrier.Busy(err) {
			t.Fatal("a pipe-churn refusal is Busy")
		}
		want := min(time.Duration(i+1)*500*time.Millisecond, wscarrier.MaxScheduledRetryAfter)
		if d := le.RetryAfter(); d < want-100*time.Millisecond || d > want+10*time.Millisecond {
			t.Fatalf("refusal %d told %v, want about %v", i, d, want)
		} else if d < prev {
			t.Fatalf("refusal %d told %v, sooner than the one before (%v)", i, d, prev)
		} else {
			prev = d
		}
	}
	// Another source's refusals start from their own bucket.
	for i := range 3 {
		mustAdmit(t, a, fmt.Sprintf("198.51.100.8:%d", i+1)).Done()
	}
	_, err := a.admit("198.51.100.8:9")
	var le *LimitError
	if !errors.As(err, &le) || le.RetryAfter() > 600*time.Millisecond {
		t.Fatalf("another source's first refusal: %v, want about 500ms", err)
	}
}
