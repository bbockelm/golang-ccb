package ccbserver

import (
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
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

// expire admits a pipe from remote, establishes it and closes it as the
// broker's own deadline (probation or first bytes) does.
func expire(t *testing.T, a *pipeAdmitter, remote string) {
	t.Helper()
	tk := mustAdmit(t, a, remote)
	tk.Established()
	a.expired(&ticketedPipe{ticket: tk})
	tk.Done()
}

// A pipe the broker's own deadline closed spends no pipe churn while the
// broker may be the slow one -- its pending connections are high, or the
// source was at its pending cap within the minute -- but a pipe its peer
// closed always spends: reaching its own pending cap must not excuse a
// source's churn.
func TestPipeChurnCrowdedBrokerExcusesOnlyItsOwnCloses(t *testing.T) {
	const src = "198.51.100.7"
	for _, tc := range []struct {
		name  string
		crowd func(lm *limiter)
	}{
		{"broker saturated", func(lm *limiter) { lm.rep.setSaturated(func() bool { return true }) }},
		{"at its pending cap", func(lm *limiter) { lm.rep.pendingCapHit(ep(src)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, lm, _ := newAdmitter(t, churnLimits(), 0)
			tc.crowd(lm)
			for i := range 10 {
				expire(t, a, fmt.Sprintf("%s:%d", src, i+1))
			}
			if tokens := churnTokens(lm, src); tokens < 2.9 {
				t.Fatalf("%.2f tokens left after pipes the broker's deadlines closed, want all 3", tokens)
			}
			for i := range 3 {
				churn(t, a, fmt.Sprintf("%s:%d", src, i+20))
			}
			if _, err := a.admit(src + ":99"); !isLimit(err, kindPipeChurn) {
				t.Fatalf("after three pipes the peer closed: %v, want a pipe-churn refusal", err)
			}
		})
	}
	t.Run("not crowded", func(t *testing.T) {
		a, _, _ := newAdmitter(t, churnLimits(), 0)
		for i := range 3 {
			expire(t, a, fmt.Sprintf("%s:%d", src, i+1))
		}
		if _, err := a.admit(src + ":99"); !isLimit(err, kindPipeChurn) {
			t.Fatalf("after three pipes closed by deadline with the broker not crowded: %v, want a refusal", err)
		}
	})
}

// A source that holds its whole pending-pipes cap and opens one more -- so
// it was at its pending cap -- and then opens and drops pipes itself is
// refused once its burst is spent, as any other.
func TestPipeChurnNotExcusedBySourcesOwnCap(t *testing.T) {
	l := churnLimits()
	l.Default.MaxPendingPipes = 8
	a, _, _ := newAdmitter(t, l, 0)
	const src = "198.51.100.10"
	var held []*pipeTicket
	for i := range 8 {
		held = append(held, mustAdmit(t, a, fmt.Sprintf("%s:%d", src, i+1)))
	}
	if _, err := a.admit(src + ":100"); !isLimit(err, kindPendingPipes) {
		t.Fatalf("past the pending-pipes cap: %v, want a pending-pipes refusal", err)
	}
	held[0].Done() // never established: spends nothing, makes room
	for i := range 3 {
		churn(t, a, fmt.Sprintf("%s:%d", src, i+200))
	}
	if _, err := a.admit(src + ":300"); !isLimit(err, kindPipeChurn) {
		t.Fatalf("after its burst of peer-closed pipes: %v, want a pipe-churn refusal", err)
	}
}

// A source a real identity vouches for gets vouchedChurnFactor times the
// budget; a registration alone -- whose identity may be CLAIMTOBE -- does
// not earn it, and the larger budget lapses with the class's VouchTime.
func TestPipeChurnVouchedBudget(t *testing.T) {
	const src = "198.51.100.7"
	t.Run("registration only", func(t *testing.T) {
		a, lm, _ := newAdmitter(t, churnLimits(), 0)
		defer lm.rep.registered(ep(src))()
		for i := range 3 {
			churn(t, a, fmt.Sprintf("%s:%d", src, i+1))
		}
		if _, err := a.admit(src + ":99"); !isLimit(err, kindPipeChurn) {
			t.Fatalf("a source vouched for only by a registration: %v, want the ordinary budget's refusal", err)
		}
	})
	t.Run("real identity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a, lm, _ := newAdmitter(t, churnLimits(), 0)
			lm.rep.vouch(ep(src))
			const n = 12 // four times the ordinary burst of 3
			for i := range n {
				churn(t, a, fmt.Sprintf("%s:%d", src, i+1))
			}
			if _, err := a.admit(src + ":99"); !isLimit(err, kindPipeChurnVouched) {
				t.Fatalf("after %d pipes from a source a real identity vouches for: %v, want the vouched budget's refusal", n, err)
			}
			// Past VouchTime the ordinary budget applies again, still full.
			time.Sleep(lm.policy().limits.Default.VouchTime + time.Second)
			for i := range 3 {
				churn(t, a, fmt.Sprintf("%s:%d", src, i+100))
			}
			if _, err := a.admit(src + ":199"); !isLimit(err, kindPipeChurn) {
				t.Fatalf("past VouchTime: %v, want the ordinary budget's refusal", err)
			}
		})
	})
}
