package ccbserver

import (
	"fmt"
	"sync"
	"testing"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// Concurrent sources, known and unknown, in and out of the ASN
// table, opening WebSocket pipes and HTTPS sessions that hold bytes, are
// authorized (vouching or not), expire or close, while blocks are learned
// and demoted: everything is given back exactly once.
func TestConcurrentAccountingBalances(t *testing.T) {
	l := asnLimits(t, asnTestData)
	l.Default.MaxPending = 0
	l.Default.MaxPendingClass = 0
	l.Default.MaxPendingPipes = 0
	l.Default.PipeChurn = Rate{}
	l.Default.Connect = Rate{}
	l.Default.ProbeLockout = Lockout{}
	l.Default.AuthLockout = Lockout{}
	a, lm, _ := newAdmitter(t, l, 0)
	a.setCaps(64, 32)
	makeKnown(lm, "198.51.100.1")
	srcs := []string{"198.51.100.%d", "203.0.113.%d", "192.0.2.%d", "100.64.0.%d", "2001:db8::%d"}
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 300 {
				f := srcs[(g+i)%len(srcs)]
				host := fmt.Sprintf(f, 1+(g*7+i)%40)
				remote := host + ":1"
				if f == "2001:db8::%d" {
					remote = "[" + host + "]:1"
				}
				var tk wscarrier.Ticket
				var err error
				if i%2 == 0 {
					tk, err = a.admitHTTPS(remote)
				} else {
					tk, err = a.admit(remote)
				}
				if err != nil {
					continue
				}
				pt := tk.(*pipeTicket)
				_ = pt.Reserve(1000 + i)
				switch i % 5 {
				case 0:
					pt.commandAuthorizes(true)
					pt.Authorized()
				case 1:
					pt.commandAuthorizes(false)
					pt.Authorized()
				case 2:
					a.expired(nil) // no ticket: nothing
					a.failedHTTPS(pt)
				case 3:
					pt.Release(500)
				}
				if i%17 == 0 {
					lm.rep.score(ep(host), silentPipePenalty)
				}
				pt.Done()
				pt.Done()
			}
		}()
	}
	wg.Wait()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.unauthTotal != 0 || a.unauthUnknown != 0 || len(a.unauthASN) != 0 || len(a.unauth) != 0 {
		t.Errorf("unauth total %d unknown %d asn %v src %v", a.unauthTotal, a.unauthUnknown, a.unauthASN, a.unauth)
	}
	if a.httpsTotal != 0 || a.httpsUnknown != 0 || a.httpsKnownHolders != 0 {
		t.Errorf("https total %d unknown %d known holders %d", a.httpsTotal, a.httpsUnknown, a.httpsKnownHolders)
	}
	for k, h := range a.https {
		if h.held != 0 || h.heldKnown != 0 || h.authHeld != 0 {
			t.Errorf("https %v holds %d (%d known, %d authorized)", k, h.held, h.heldKnown, h.authHeld)
		}
	}
	lm.mu.Lock()
	defer lm.mu.Unlock()
	if len(lm.counts) != 0 || len(lm.bytes) != 0 || lm.holdersTotal != 0 || lm.holdersUnknownTotal != 0 ||
		len(lm.holderUnknown) != 0 || len(lm.holdersUnknown) != 0 {
		t.Errorf("limiter counts %v bytes %v holders %d unknown %d %v %v", lm.counts, lm.bytes, lm.holdersTotal,
			lm.holdersUnknownTotal, lm.holderUnknown, lm.holdersUnknown)
	}
	if n := lm.overReleases.Load(); n != 0 {
		t.Errorf("%d over-releases", n)
	}
}
