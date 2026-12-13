package ccbserver

import (
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// churn admits a pipe from remote, establishes it and closes it unauthorized.
func churn(t *testing.T, a *pipeAdmitter, remote string) {
	t.Helper()
	tk := mustAdmit(t, a, remote)
	tk.Established()
	tk.Done()
}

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
		tk.(*pipeTicket).Established()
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
		tk.(*pipeTicket).Established()
		tk.Authorized()
		tk.Done()
	}

	const churner = "198.51.100.7"
	for i := range 3 {
		churn(t, a, fmt.Sprintf("%s:%d", churner, i+1))
	}
	if _, err := a.admit(churner + ":9"); !isLimit(err, kindPipeChurn) {
		t.Fatalf("a fourth pipe after three unauthorized closes: %v, want a pipe-churn refusal", err)
	}
	// Another source is unaffected, and so is loopback.
	churn(t, a, "198.51.100.9:1")
	for range 10 {
		churn(t, a, "127.0.0.1:1")
	}
	if _, err := a.admit(good + ":1"); err != nil {
		t.Fatalf("the source whose pipes were authorized was refused: %v", err)
	}
}

// Pipes admitted together and then closed together, unauthorized, all pay:
// the bucket goes below empty and the source waits for it to refill past
// them -- but no further than one burst below empty.
func TestPipeChurnPipesInFlightAllPay(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.PipeChurn = Rate{PerSecond: 0.001, Burst: 2}
	a, lm, _ := newAdmitter(t, l, 0)
	const src = "198.51.100.7"
	var held []*pipeTicket
	for i := range 5 {
		tk := mustAdmit(t, a, fmt.Sprintf("%s:%d", src, i+1))
		tk.Established()
		held = append(held, tk)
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
	if tokens := b.lim.Tokens(); tokens > -1.9 || tokens < -2.1 {
		t.Fatalf("%.2f tokens left after five unauthorized closes from a burst of 2, want -2: one burst below empty", tokens)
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
	synctest.Test(t, churnRefusalsAreSpread) // no refill while it runs
}

func churnRefusalsAreSpread(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.PipeChurn = Rate{PerSecond: 2, Burst: 3}
	a, _, _ := newAdmitter(t, l, 0)
	const src = "198.51.100.7"
	for i := range 3 {
		churn(t, a, fmt.Sprintf("%s:%d", src, i+1))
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
		if d := le.RetryAfter(); d != want {
			t.Fatalf("refusal %d told %v, want about %v", i, d, want)
		} else if d < prev {
			t.Fatalf("refusal %d told %v, sooner than the one before (%v)", i, d, prev)
		} else {
			prev = d
		}
	}
	// Another source's refusals start from their own bucket.
	for i := range 3 {
		churn(t, a, fmt.Sprintf("198.51.100.8:%d", i+1))
	}
	_, err := a.admit("198.51.100.8:9")
	var le *LimitError
	if !errors.As(err, &le) || le.RetryAfter() != 500*time.Millisecond {
		t.Fatalf("another source's first refusal: %v, want 500ms", err)
	}
}

// churnTokens is the source's pipe-churn bucket level, or its burst when it
// has none.
func churnTokens(lm *limiter, src string) float64 {
	lm.mu.Lock()
	b := lm.buckets[bucketKey{kind: kindPipeChurn, scope: scopeSource, class: defaultClassName, source: src}]
	lm.mu.Unlock()
	if b == nil {
		return float64(lm.policy().limits.Default.PipeChurn.Burst)
	}
	return b.lim.Tokens()
}

func churnLimits() Limits {
	l := lockoutLimits(BanEnforce)
	l.Default.PipeChurn = Rate{PerSecond: 0.001, Burst: 3}
	return l
}

// A pipe the broker refuses after admitting it -- at its session limits,
// for a missing or refused token, at the used-ID set -- was never
// established, and spends nothing.
func TestPipeChurnNotSpentByBrokerRefusals(t *testing.T) {
	a, lm, _ := newAdmitter(t, churnLimits(), 0)
	const src = "198.51.100.7"
	for i := range 50 {
		mustAdmit(t, a, fmt.Sprintf("%s:%d", src, i+1)).Done()
	}
	if tokens := churnTokens(lm, src); tokens < 2.9 {
		t.Fatalf("%.2f tokens left after 50 pipes refused by the broker, want all 3", tokens)
	}
}

// Only a pipe that closes unauthorized soon after it was established spends:
// one that lived past the admitter's churn window is not churn. With the
// probation off nothing spends.
func TestPipeChurnOnlyForShortLivedPipes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, lm, _ := newAdmitter(t, churnLimits(), 0)
		const src = "198.51.100.7"
		var long []*pipeTicket
		for i := range 5 {
			tk := mustAdmit(t, a, fmt.Sprintf("%s:%d", src, i+1))
			tk.Established()
			long = append(long, tk)
		}
		time.Sleep(a.churnWindow + time.Second)
		for _, tk := range long {
			tk.Done() // a proxy restart, hours later
		}
		if tokens := churnTokens(lm, src); tokens < 2.9 {
			t.Fatalf("%.2f tokens left after long-lived pipes closed, want all 3", tokens)
		}
		tk := mustAdmit(t, a, src+":9")
		tk.Established()
		time.Sleep(a.churnWindow - time.Second)
		tk.Done()
		if tokens := churnTokens(lm, src); tokens > 2.1 {
			t.Fatalf("%.2f tokens left after a pipe closed within the window, want 2", tokens)
		}
	})
	t.Run("probation off", func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, churnLimits())
		a := newPipeAdmitter(lm, 0, false)
		for i := range 10 {
			tk, err := a.admit(fmt.Sprintf("198.51.100.7:%d", i+1))
			if err != nil {
				t.Fatalf("pipe %d refused with the probation off: %v", i, err)
			}
			tk.(*pipeTicket).Established()
			tk.Done()
		}
	})
}

// A source is excused its pipe churn while the broker is saturated, while
// it was at its pending cap within the minute, and while it is vouched for:
// the broker may be the slow one, and a source with a real identity
// authorized lately is not opening pipes that lead nowhere.
func TestPipeChurnExemptions(t *testing.T) {
	const src = "198.51.100.7"
	t.Run("broker saturated", func(t *testing.T) {
		a, lm, _ := newAdmitter(t, churnLimits(), 0)
		lm.rep.setSaturated(func(endpoint) bool { return true })
		for i := range 10 {
			churn(t, a, fmt.Sprintf("%s:%d", src, i+1))
		}
	})
	t.Run("at its pending cap", func(t *testing.T) {
		a, lm, _ := newAdmitter(t, churnLimits(), 0)
		lm.rep.pendingCapHit(ep(src))
		for i := range 10 {
			churn(t, a, fmt.Sprintf("%s:%d", src, i+1))
		}
	})
	t.Run("vouched", func(t *testing.T) {
		a, lm, _ := newAdmitter(t, churnLimits(), 0)
		good := mustAdmit(t, a, src+":1")
		good.Established()
		good.Authorized()
		for i := range 10 {
			churn(t, a, fmt.Sprintf("%s:%d", src, i+2))
		}
		if tokens := churnTokens(lm, src); tokens < 2.9 {
			t.Fatalf("%.2f tokens left while the source is vouched for, want all 3", tokens)
		}
	})
	t.Run("not exempt", func(t *testing.T) {
		a, _, _ := newAdmitter(t, churnLimits(), 0)
		for i := range 3 {
			churn(t, a, fmt.Sprintf("%s:%d", src, i+1))
		}
		if _, err := a.admit(src + ":9"); !isLimit(err, kindPipeChurn) {
			t.Fatalf("with no exemption: %v, want a pipe-churn refusal", err)
		}
	})
}

// The longest Retry-After a pipe-churn refusal gives is when a bucket one
// burst below empty next holds a token, (burst+1)/rate -- 40 s at the
// defaults -- or the schedule's cap, if that is longer.
func TestPipeChurnLongestRetryAfter(t *testing.T) {
	synctest.Test(t, longestChurnRetryAfter) // no refill while it runs
}

func longestChurnRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		rate Rate
		want time.Duration
	}{
		{DefaultPipeChurn, time.Duration(float64(DefaultPipeChurn.Burst+1) / DefaultPipeChurn.PerSecond * float64(time.Second))},
		{Rate{PerSecond: 2, Burst: 3}, wscarrier.MaxScheduledRetryAfter},
	} {
		l := lockoutLimits(BanEnforce)
		l.Default.PipeChurn = tc.rate
		l.Default.MaxPendingPipes = 0 // hold more than a burst at once
		a, lm, _ := newAdmitter(t, l, 0)
		const src = "198.51.100.7"
		var held []*pipeTicket
		for i := range 2*tc.rate.Burst + 10 { // more than enough to reach the floor
			tk := mustAdmit(t, a, fmt.Sprintf("%s:%d", src, i%60000+1))
			tk.Established()
			held = append(held, tk)
		}
		for _, tk := range held {
			tk.Done()
		}
		if tokens := churnTokens(lm, src); tokens != -float64(tc.rate.Burst) {
			t.Fatalf("%v: %.2f tokens, want the floor of %d", tc.rate, tokens, -tc.rate.Burst)
		}
		longest := time.Duration(0)
		for range 1000 {
			_, err := a.admit(src + ":9")
			var le *LimitError
			if !errors.As(err, &le) {
				t.Fatalf("%v: %v, want a refusal", tc.rate, err)
			}
			longest = max(longest, le.RetryAfter())
		}
		if longest != tc.want {
			t.Fatalf("%v: the longest Retry-After was %v, want %v", tc.rate, longest, tc.want)
		}
	}
}
