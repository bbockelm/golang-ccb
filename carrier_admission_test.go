package ccbserver

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// repReasons is what ip has been scored for on t, in the default class,
// since its bucket was last empty.
func repReasons(lm *limiter, ip string, t track) map[string]int {
	r := lm.rep
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.sources[srcKey{defaultClassName, ip}]
	if st == nil {
		return nil
	}
	out := map[string]int{}
	for k, v := range st.tracks[t].reasons {
		out[k] = v
	}
	return out
}

func repLevel(lm *limiter, ip string, t track) float64 {
	r := lm.rep
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.sources[srcKey{defaultClassName, ip}]; st != nil {
		return st.tracks[t].level
	}
	return 0
}

func repVouched(lm *limiter, ip string) bool {
	r := lm.rep
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.sources[srcKey{defaultClassName, ip}]
	return st != nil && r.vouchedLocked(st, time.Now())
}

// pendingPipesFrom is how many places among its pending pipes the source at
// ip holds.
func pendingPipesFrom(lm *limiter, ip string) int {
	return heldFrom(lm, kindPendingPipes, ip)
}

func heldFrom(lm *limiter, kind limitKind, ip string) int {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	return lm.counts[countKey{kind: kind, scope: scopeSource, class: defaultClassName, source: ip}]
}

// lockOut scores ip on the probe track until it is locked out.
func lockOut(t *testing.T, lm *limiter, ip string) {
	t.Helper()
	for range 20 {
		lm.rep.score(ep(ip), silentPipePenalty)
	}
	if lm.rep.lockoutCount() == 0 {
		t.Fatalf("%s was not locked out", ip)
	}
}

func newAdmitter(t *testing.T, l Limits, maxUnauth int) (*pipeAdmitter, *limiter, *fakeJournal) {
	t.Helper()
	lm, j, _ := newRepLimiter(t, l)
	return newPipeAdmitter(lm, maxUnauth, true), lm, j
}

func mustAdmit(t *testing.T, a *pipeAdmitter, remote string) *pipeTicket {
	t.Helper()
	tk, err := a.admit(remote)
	if err != nil {
		t.Fatalf("admitting a pipe from %s: %v", remote, err)
	}
	return tk.(*pipeTicket)
}

// A pipe is admitted like a connection: a locked-out source is refused (in
// enforce mode only), and the pipe is pending until it is authorized or
// closes.
func TestPipeAdmissionLockoutAndPending(t *testing.T) {
	const src = "198.51.100.7"
	t.Run("enforced lockout refuses", func(t *testing.T) {
		a, lm, _ := newAdmitter(t, lockoutLimits(BanEnforce), 0)
		lockOut(t, lm, src)
		_, err := a.admit(src + ":40000")
		var le *LimitError
		if !errors.As(err, &le) || le.Scope != scopeLockedOut {
			t.Fatalf("admit = %v, want a lockout refusal", err)
		}
		if a.screen(src+":40001") == nil {
			t.Fatal("screen let a locked-out source through")
		}
		if _, err := a.admit("198.51.100.8:40000"); err != nil {
			t.Fatalf("another source was refused: %v", err)
		}
	})
	t.Run("observed lockout admits", func(t *testing.T) {
		a, lm, _ := newAdmitter(t, lockoutLimits(BanObserve), 0)
		lockOut(t, lm, src)
		mustAdmit(t, a, src+":40000")
		if err := a.screen(src + ":40001"); err != nil {
			t.Fatalf("screen refused in observe mode: %v", err)
		}
	})
	t.Run("pending until authorized or closed", func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.Default.MaxPendingPipes = 2
		a, lm, _ := newAdmitter(t, l, 0)
		t1 := mustAdmit(t, a, src+":1")
		t2 := mustAdmit(t, a, src+":2")
		if n := pendingPipesFrom(lm, src); n != 2 {
			t.Fatalf("%d pending, want 2", n)
		}
		if _, err := a.admit(src + ":3"); err == nil {
			t.Fatal("a third pipe was admitted past MaxPendingPipes = 2")
		}
		t1.Authorized()
		t1.Authorized()
		mustAdmit(t, a, src+":4")
		t2.Done()
		t2.Done()
		mustAdmit(t, a, src+":5")
		t1.Done()
		if n := pendingPipesFrom(lm, src); n != 2 {
			t.Fatalf("%d pending after authorizations and closes, want 2", n)
		}
	})
	t.Run("loopback exempt", func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.Default.MaxPendingPipes = 1
		a, _, _ := newAdmitter(t, l, 0)
		for range 3 {
			mustAdmit(t, a, "127.0.0.1:1")
		}
	})
}

// Refusals for capacity -- a rate, a pending cap, the unauthorized cap --
// are never scored, however many there are.
func TestPipeCapacityRefusalsScoreNothing(t *testing.T) {
	const src = "198.51.100.7"
	l := lockoutLimits(BanEnforce)
	l.Default.ConnectClass = Rate{PerSecond: 0.001, Burst: 3}
	l.Default.MaxPendingPipes = 2
	a, lm, _ := newAdmitter(t, l, 1)
	refused := 0
	for range 500 {
		if tk, err := a.admit(src + ":1"); err != nil {
			refused++
		} else {
			tk.Done()
		}
	}
	if refused < 490 {
		t.Fatalf("only %d of 500 admissions refused; the limits are not applied", refused)
	}
	if lv := repLevel(lm, src, trackProbe) + repLevel(lm, src, trackAuth); lv != 0 {
		t.Fatalf("capacity refusals scored %v", lv)
	}
	if lm.rep.lockoutCount() != 0 {
		t.Fatal("capacity refusals locked the source out")
	}
}

// The per-source cap on unauthorized pipes counts by the class's source
// prefix, frees a place on authorization or close, and is off at 0.
func TestPerSourceUnauthorizedCap(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.SourcePrefixV4 = 24
	a, _, _ := newAdmitter(t, l, 2)
	t1 := mustAdmit(t, a, "198.51.100.7:1")
	mustAdmit(t, a, "198.51.100.8:1")
	_, err := a.admit("198.51.100.9:1")
	var le *LimitError
	if !errors.As(err, &le) || le.What != "unauthorized carrier pipes" {
		t.Fatalf("a third pipe from the /24 got %v, want the unauthorized cap", err)
	}
	mustAdmit(t, a, "203.0.113.1:1") // another source
	t1.Authorized()
	t3 := mustAdmit(t, a, "198.51.100.9:2")
	if n := a.unauthorizedFrom("198.51.100.1"); n != 2 {
		t.Fatalf("%d unauthorized from the /24, want 2", n)
	}
	t3.Done()
	if n := a.unauthorizedFrom("198.51.100.1"); n != 1 {
		t.Fatalf("%d unauthorized from the /24 after a close, want 1", n)
	}

	off, _, _ := newAdmitter(t, lockoutLimits(BanEnforce), 0)
	for range 50 {
		mustAdmit(t, off, "198.51.100.7:1")
	}
}

// An authorized pipe vouches for the address it came from while it is open,
// and for VouchTime after it closes, as a registration does.
func TestAuthorizedPipeVouches(t *testing.T) {
	const src = "198.51.100.7"
	a, lm, j := newAdmitter(t, lockoutLimits(BanEnforce), 0)
	tk := mustAdmit(t, a, src+":1")
	if repVouched(lm, src) {
		t.Fatal("a pipe not yet authorized vouched for its source")
	}
	tk.Authorized()
	if !repVouched(lm, src) {
		t.Fatal("an authorized pipe did not vouch for its source")
	}
	for range 40 {
		lm.rep.score(ep(src), silentPipePenalty)
	}
	if lm.rep.lockoutCount() != 0 {
		t.Fatal("a source with an authorized pipe open was locked out")
	}
	if len(j.of(recordLockoutVouched)) == 0 {
		t.Fatal("no vouched record for a source that reached its threshold")
	}
	tk.Done()
	if !repVouched(lm, src) {
		t.Fatal("the source was not vouched for after its authorized pipe closed")
	}
}

// What the carrier listener reports scores on the right track.
func TestPipeRejectionsAndSilenceScore(t *testing.T) {
	const src = "198.51.100.7"
	a, lm, _ := newAdmitter(t, lockoutLimits(BanEnforce), 0)
	a.rejected(src+":1", wscarrier.RejectBadToken)
	a.rejected(src+":1", wscarrier.RejectNoToken)
	a.rejected(src+":1", wscarrier.RejectNotCarrier)
	a.rejected(src+":1", wscarrier.RejectTooLarge)
	if got := repReasons(lm, src, trackAuth); got[reasonBadToken] != 1 || got[reasonNoToken] != 1 {
		t.Fatalf("auth reasons %v", got)
	}
	if lv := repLevel(lm, src, trackAuth); lv < 2.9 || lv > 3 { // drained a hair since
		t.Fatalf("auth level %v, want 3 (bad token 2, no token 1)", lv)
	}
	if got := repReasons(lm, src, trackProbe); got[reasonNotCarrier] != 1 || got[reasonMessageTooLarge] != 1 {
		t.Fatalf("probe reasons %v", got)
	}
	if lv := repLevel(lm, src, trackProbe); lv < 5.9 || lv > 6 {
		t.Fatalf("probe level %v, want 6 (not a carrier request 1, too large 5)", lv)
	}

	tk := mustAdmit(t, a, "198.51.100.9:1")
	a.silent(&ticketedPipe{ticket: tk})
	if got := repReasons(lm, "198.51.100.9", trackProbe); got[reasonSilent] != 1 {
		t.Fatalf("a silent pipe scored %v", got)
	}
	tk2 := mustAdmit(t, a, "198.51.100.10:1")
	tk2.Authorized()
	a.silent(&ticketedPipe{ticket: tk2})
	if lv := repLevel(lm, "198.51.100.10", trackProbe); lv != 0 {
		t.Fatalf("an authorized pipe's silence scored %v", lv)
	}

	tk3 := mustAdmit(t, a, "198.51.100.11:1")
	a.overrun(&ticketedPipe{ticket: tk3})
	if got := repReasons(lm, "198.51.100.11", trackProbe); got[reasonStreamOverrun] != 1 {
		t.Fatalf("an overrunning pipe scored %v", got)
	}
	if lv := repLevel(lm, "198.51.100.11", trackProbe); lv < 4.9 || lv > 5 {
		t.Fatalf("an overrunning pipe scored %v, want 5", lv)
	}
	tk4 := mustAdmit(t, a, "198.51.100.12:1")
	tk4.Authorized()
	a.overrun(&ticketedPipe{ticket: tk4})
	if lv := repLevel(lm, "198.51.100.12", trackProbe); lv != 0 {
		t.Fatalf("an authorized pipe's overrun scored %v", lv)
	}
}

// ticketedPipe is a carrier pipe admitted with ticket, whose peer must be
// authorized.
type ticketedPipe struct {
	net.Conn
	ticket *pipeTicket
	closed atomic.Bool
}

func (p *ticketedPipe) Ticket() wscarrier.Ticket { return p.ticket }
func (p *ticketedPipe) Authorized() bool         { return false }
func (p *ticketedPipe) Authorize()               { p.ticket.Authorized() }
func (p *ticketedPipe) Close() error {
	p.closed.Store(true)
	if p.Conn == nil {
		return nil
	}
	return p.Conn.Close()
}

// pipeStreams serves a MuxListener over ticketedPipes, for streams that
// carry a ticket.
type pipeStreams struct {
	ml    *carrier.MuxListener
	conns chan net.Conn
	once  sync.Once
	done  chan struct{}
}

func (p *pipeStreams) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}
func (p *pipeStreams) Close() error   { p.once.Do(func() { close(p.done) }); return nil }
func (p *pipeStreams) Addr() net.Addr { return &net.TCPAddr{} }

func newPipeStreams(t *testing.T) *pipeStreams {
	t.Helper()
	p := &pipeStreams{conns: make(chan net.Conn), done: make(chan struct{})}
	p.ml = carrier.NewMuxListener(p, carrier.WithFirstStreamTimeout(time.Hour))
	t.Cleanup(func() { _ = p.ml.Close() })
	return p
}

// stream opens a pipe admitted with tk and returns the broker's end of one
// stream over it, and the pipe.
func (p *pipeStreams) stream(t *testing.T, tk *pipeTicket) (net.Conn, *ticketedPipe) {
	t.Helper()
	client, server := net.Pipe()
	pipe := &ticketedPipe{Conn: server, ticket: tk}
	p.conns <- pipe
	d, err := carrier.NewMuxDialer(client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	st, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv, err := p.ml.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, pipe
}

// A stream over a pipe not yet authorized is scored against the address the
// pipe came from, and refused (its pipe closed) while that address is locked
// out; once the pipe is authorized its streams are scored per class only.
func TestStreamsScoreAgainstThePipeUntilAuthorized(t *testing.T) {
	const src = "198.51.100.7"
	a, lm, _ := newAdmitter(t, lockoutLimits(BanEnforce), 0)
	ps := newPipeStreams(t)

	tk := mustAdmit(t, a, src+":1")
	st, _ := ps.stream(t, tk)
	if got := lm.scoreEndpointOf(st); got.noSource || got.addr.String() != src {
		t.Fatalf("a stream on an unauthorized pipe scores against %+v, want %s", got, src)
	}
	if got := lm.endpointOf(st); !got.noSource {
		t.Fatalf("rate limits see a pipe stream as %+v, want it counted per class only", got)
	}
	tk.Authorized()
	if got := lm.scoreEndpointOf(st); !got.noSource {
		t.Fatalf("a stream on an authorized pipe scores against %+v, want no source", got)
	}

	tk2 := mustAdmit(t, a, "198.51.100.9:1")
	st2, pipe2 := ps.stream(t, tk2)
	if _, err := lm.admitConn(st2); err != nil {
		t.Fatalf("a stream from a source in good standing was refused: %v", err)
	}
	lockOut(t, lm, "198.51.100.9")
	if _, err := lm.admitConn(st2); err == nil {
		t.Fatal("a stream on an unauthorized pipe from a locked-out source was admitted")
	}
	deadline := time.Now().Add(10 * time.Second)
	for !pipe2.closed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the pipe of a locked-out source was not closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// An authorized pipe from a locked-out address keeps its streams.
	lockOut(t, lm, src)
	if _, err := lm.admitConn(st); err != nil {
		t.Fatalf("a stream on an authorized pipe was refused for its address's lockout: %v", err)
	}
}

// The stream cap applies by default, and steps aside by default when the
// probation is off -- pipes that are never authorized are then expected --
// unless set explicitly.
func TestUnauthorizedLimitsFollowProbation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cfg     Config
		streams int
	}{
		{"defaults", Config{}, carrier.DefaultUnauthorizedStreams},
		{"probation off", Config{CarrierPipeProbationOff: true}, 0},
		{"probation off, set", Config{CarrierPipeProbationOff: true, CarrierMaxUnauthorizedStreams: 3}, 3},
		{"turned off", Config{CarrierMaxUnauthorizedStreamsOff: true}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{cfg: tc.cfg}
			if got := s.unauthorizedStreams(); got != tc.streams {
				t.Errorf("stream cap %d, want %d", got, tc.streams)
			}
		})
	}
}

// unauthorizedFrom is how many pipes from the source at ip are not yet
// authorized, for tests.
func (a *pipeAdmitter) unauthorizedFrom(ip string) int {
	ep := a.lim.endpointForString(ip)
	key := keyIn(a.lim.policy().classify(ep.addr), ep.addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unauth[key]
}

// With the probation off, a pipe is still checked against its source's
// pending-pipes cap as it opens, but does not hold a place there: a pipe that is
// never authorized would hold it for life.
func TestPipeHoldsNoPendingWithProbationOff(t *testing.T) {
	const src = "198.51.100.7"
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPendingPipes = 2
	lm, _, _ := newRepLimiter(t, l)
	a := newPipeAdmitter(lm, 0, false)
	for i := range 10 {
		if _, err := a.admit(src + ":1"); err != nil {
			t.Fatalf("pipe %d refused: %v", i, err)
		}
	}
	if n := pendingPipesFrom(lm, src); n != 0 {
		t.Fatalf("%d pending places held with the probation off, want none", n)
	}
}

// A first-bytes closure is not scored while the broker is the slow one: for
// a minute after the source hit its pending cap, as other handshake
// timeouts are not.
func TestSilentPipeIsSaturable(t *testing.T) {
	const src = "198.51.100.7"
	a, lm, _ := newAdmitter(t, lockoutLimits(BanEnforce), 0)
	tk := mustAdmit(t, a, src+":1")
	lm.rep.pendingCapHit(ep(src))
	a.silent(&ticketedPipe{ticket: tk})
	if lv := repLevel(lm, src, trackProbe); lv != 0 {
		t.Fatalf("a silent pipe scored %v while its source was at its pending cap", lv)
	}
	tk2 := mustAdmit(t, a, "198.51.100.8:1")
	a.silent(&ticketedPipe{ticket: tk2})
	if lv := repLevel(lm, "198.51.100.8", trackProbe); lv < 1.9 || lv > 2 {
		t.Fatalf("a silent pipe scored %v, want 2", lv)
	}
}

// A pipe refused by the per-source unauthorized cap spends no connect token.
func TestUnauthorizedCapRefusalSpendsNoToken(t *testing.T) {
	const src = "198.51.100.7"
	l := lockoutLimits(BanEnforce)
	l.Default.Connect = Rate{PerSecond: 0.001, Burst: 2}
	a, _, _ := newAdmitter(t, l, 1)
	first := mustAdmit(t, a, src+":1")
	if _, err := a.admit(src + ":2"); err == nil {
		t.Fatal("a second unauthorized pipe was admitted past the cap of 1")
	}
	first.Done()
	if _, err := a.admit(src + ":3"); err != nil {
		t.Fatalf("the source's second token was spent by the refused pipe: %v", err)
	}
}

// A pipe open is not held to the per-source connection rate -- a site of
// thousands of inside brokers behind one address reconnects them all at
// once -- but a class or broker-wide rate still applies, as does the
// per-source rate to the source's TCP connections.
func TestPipeOpensSkipThePerSourceConnectRate(t *testing.T) {
	const src = "198.51.100.7"
	l := lockoutLimits(BanEnforce)
	l.Default.Connect = Rate{PerSecond: 0.001, Burst: 1}
	a, lm, _ := newAdmitter(t, l, 0)
	for i := range 50 {
		tk, err := a.admit(fmt.Sprintf("%s:%d", src, i+1))
		if err != nil {
			t.Fatalf("pipe %d from one source refused: %v", i, err)
		}
		tk.Done()
	}
	if !admitted(lm, src) {
		t.Fatal("the source's first TCP connection was refused: pipes drew on its connection rate")
	}
	if admitted(lm, src) {
		t.Fatal("the source's second TCP connection was admitted past its rate of one")
	}

	l.Default.Connect = Rate{}
	l.Default.ConnectClass = Rate{PerSecond: 0.001, Burst: 2}
	a2, _, _ := newAdmitter(t, l, 0)
	for i := range 2 {
		tk := mustAdmit(t, a2, fmt.Sprintf("%s:%d", src, i+1))
		tk.Done()
	}
	if _, err := a2.admit(src + ":3"); err == nil {
		t.Fatal("a pipe was admitted past the class's connection rate")
	}
}
