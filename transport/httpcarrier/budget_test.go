package httpcarrier

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// budgetTicket is a Ticket that is also a wscarrier.Budget, counting what
// its session holds until it is authorized or done.
type budgetTicket struct {
	t     *testing.T // fails the test on a release of bytes not held
	limit int64
	busy  bool // whether a refusal is Busy

	mu         sync.Mutex
	held, peak int64
	refused    int
	closed     bool
}

type budgetError struct{ busy bool }

func (e budgetError) Error() string { return "over the test budget" }
func (e budgetError) Busy() bool    { return e.busy }

func (b *budgetTicket) Reserve(n int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	if b.limit > 0 && b.held+int64(n) > b.limit {
		b.refused++
		return budgetError{b.busy}
	}
	b.held += int64(n)
	b.peak = max(b.peak, b.held)
	return nil
}

func (b *budgetTicket) Release(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.held -= int64(n)
	if b.held < 0 {
		b.t.Errorf("released %d bytes more than were reserved", -b.held)
		b.held = 0
	}
}

func (b *budgetTicket) Authorized() { b.close() }
func (b *budgetTicket) Done()       { b.close() }

func (b *budgetTicket) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed, b.held = true, 0
}

func (b *budgetTicket) state() (held, peak int64, refused int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.held, b.peak, b.refused
}

func budgetOpts(b *budgetTicket, rejected *[]wscarrier.Rejection, mu *sync.Mutex) serverOpts {
	return serverOpts{
		admit: func(string) (wscarrier.Ticket, error) { return b, nil },
		rejected: func(_ string, why wscarrier.Rejection) {
			mu.Lock()
			defer mu.Unlock()
			*rejected = append(*rejected, why)
		},
	}
}

// What a session not yet authorized holds -- data received and not yet read,
// data sent and not yet acknowledged, request bodies while they are read --
// counts against its ticket, and stops counting when it is read or
// acknowledged.
func TestUnauthorizedSessionHoldsCount(t *testing.T) {
	b := &budgetTicket{t: t}
	var mu sync.Mutex
	var rej []wscarrier.Rejection
	ts := startServer(t, budgetOpts(b, &rej, &mu))
	c := dial(t, ts, DialConfig{Hold: time.Second})
	s := ts.accept(t)
	if _, err := c.Write(make([]byte, 100<<10)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "100 KiB unread to count", func() bool { h, _, _ := b.state(); return h == 100<<10 })
	if _, err := io.ReadFull(s, make([]byte, 100<<10)); err != nil {
		t.Fatal(err)
	}
	if h, _, _ := b.state(); h != 0 {
		t.Fatalf("%d bytes count after the broker read everything", h)
	}
	if _, peak, _ := b.state(); peak < 100<<10 {
		t.Fatalf("peak %d, want at least the 100 KiB received", peak)
	}
	if _, err := s.Write(make([]byte, 50<<10)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 50<<10)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "what the client acknowledged to stop counting", func() bool { h, _, _ := b.state(); return h == 0 })
}

// rawSession opens a session at ts by hand and returns its URL and key and
// the client to send with.
func rawSession(t *testing.T, ts *testServer) (synParams, *http.Client, string) {
	t.Helper()
	cfg := resolveDial(DialConfig{URL: ts.url, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	hc, _ := httpClient(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	syn, err := openSession(ctx, cfg, hc)
	if err != nil {
		t.Fatal(err)
	}
	return syn, hc, ts.url + "/" + syn.sessionID()
}

// reply is an answer to a request post made, its body read and closed.
type reply struct {
	StatusCode int
	Header     http.Header
}

func post(t *testing.T, hc *http.Client, url, key string, body []byte) (reply, []byte) {
	t.Helper()
	req, err := newRequest(context.Background(), url, key, body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return reply{resp.StatusCode, resp.Header}, b
}

// A body over the limit from a session not yet authorized, or a SYN over
// its own limit, is refused and reported as too large; from an authorized
// session it is refused and not reported.
func TestOversizedBodyRejected(t *testing.T) {
	b := &budgetTicket{t: t}
	var mu sync.Mutex
	var rej []wscarrier.Rejection
	ts := startServer(t, budgetOpts(b, &rej, &mu))
	syn, hc, url := rawSession(t, ts)
	resp, _ := post(t, hc, url, syn.sessionKey(), make([]byte, syn.maxBody+1))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body over the limit got %d, want 413", resp.StatusCode)
	}
	resp, _ = post(t, hc, ts.url, "", make([]byte, maxSynBody+1))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("a SYN over its limit got %d, want 413", resp.StatusCode)
	}
	sess := ts.srv.lookup(syn.sessionID())
	if sess == nil {
		t.Fatal("no session")
	}
	sess.p.Authorize()
	resp, _ = post(t, hc, url, syn.sessionKey(), make([]byte, DefaultAuthMaxBody+1))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("an authorized session's body over the limit got %d, want 413", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(rej) != 2 || rej[0] != wscarrier.RejectTooLarge || rej[1] != wscarrier.RejectTooLarge {
		t.Fatalf("rejections %v, want two too_large", rej)
	}
}

// A body the budget refuses for capacity is answered 503 with a Retry-After
// and the session stays; one refused because the source holds all it may
// ends the session.
func TestBudgetRefusal(t *testing.T) {
	for _, busy := range []bool{true, false} {
		name := map[bool]string{true: "busy", false: "source cap"}[busy]
		t.Run(name, func(t *testing.T) {
			b := &budgetTicket{t: t, limit: 1 << 10, busy: busy}
			var mu sync.Mutex
			var rej []wscarrier.Rejection
			o := budgetOpts(b, &rej, &mu)
			// A schedule already 10 s deep: a refusal for capacity is given
			// a time on it, and one at the source's own cap is not.
			now := time.Unix(1_800_000_000, 0)
			o.unauthSched = wscarrier.NewSchedule(func() time.Time { return now }, 1)
			for range 30 {
				o.unauthSched.Refuse()
			}
			ts := startServer(t, o)
			syn, hc, url := rawSession(t, ts)
			resp, body := post(t, hc, url, syn.sessionKey(), make([]byte, 8<<10))
			if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
				t.Fatalf("got %d Retry-After %q, want 503 with one", resp.StatusCode, resp.Header.Get("Retry-After"))
			}
			fromSchedule := resp.Header.Get("Retry-After") != "1"
			if fromSchedule != busy {
				t.Fatalf("Retry-After %q: from the shared schedule = %v, want %v", resp.Header.Get("Retry-After"), fromSchedule, busy)
			}
			if !bytes.Contains(body, []byte("over the test budget")) {
				t.Fatalf("the refusal does not say why: %q", body)
			}
			if h, _, refused := b.state(); refused == 0 || h != 0 {
				t.Fatalf("budget refused %d times and holds %d; want a refusal and nothing held", refused, h)
			}
			kept := ts.srv.lookup(syn.sessionID()) != nil
			if kept != busy {
				t.Fatalf("session kept = %v, want %v", kept, busy)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(rej) != 0 {
				t.Fatalf("a budget refusal was reported as %v", rej)
			}
		})
	}
}

// While memory is tight, a session without a token is offered, and made
// with, the constrained window and body limit, marked in its ID; a client
// still moves data over it, and authorization lifts it as usual. With a
// token it never is.
func TestConstrainedSession(t *testing.T) {
	var mu sync.Mutex
	tight := true
	isTight := func(string) bool { mu.Lock(); defer mu.Unlock(); return tight }
	ts := startServer(t, serverOpts{tight: isTight})
	syn, _, _ := rawSession(t, ts)
	if syn.window != ConstrainedWindow || syn.maxBody != ConstrainedMaxBody {
		t.Fatalf("offered window %d body %d while tight, want %d and %d", syn.window, syn.maxBody, ConstrainedWindow, ConstrainedMaxBody)
	}
	if syn.session[15]&constrainedBit == 0 {
		t.Fatal("a constrained session's ID is not marked")
	}

	c := dial(t, ts, DialConfig{Hold: time.Second})
	s := ts.accept(t)
	p := s.(*pipe)
	if w, bl := p.limits(); w != ConstrainedWindow || bl != ConstrainedMaxBody {
		t.Fatalf("session made with window %d body %d, want the constrained ones", w, bl)
	}
	go echo(s)
	roundTrip(t, c, randomBytes(1, 1<<20), 30*time.Second)
	p.Authorize()
	if w, bl := p.limits(); w != DefaultWindow || bl != DefaultAuthMaxBody {
		t.Fatalf("authorized: window %d body %d, want %d and %d", w, bl, DefaultWindow, DefaultAuthMaxBody)
	}

	mu.Lock()
	tight = false
	mu.Unlock()
	syn, _, _ = rawSession(t, ts)
	if syn.window != DefaultWindow || syn.maxBody != DefaultUnauthMaxBody || syn.session[15]&constrainedBit != 0 {
		t.Fatalf("offered window %d body %d (marked %v) when not tight", syn.window, syn.maxBody, syn.session[15]&constrainedBit != 0)
	}

	tokens := startServer(t, serverOpts{tight: func(string) bool { return true },
		verify: func(context.Context, string) (string, error) { return "node", nil }})
	cfg := resolveDial(DialConfig{URL: tokens.url, Token: "good", Proxy: wscarrier.NoProxy})
	hc, _ := httpClient(cfg)
	syn, err := openSession(context.Background(), cfg, hc)
	if err != nil {
		t.Fatal(err)
	}
	if syn.window == ConstrainedWindow || syn.session[15]&constrainedBit != 0 {
		t.Fatal("a session with a token was constrained")
	}
}

// The constrained mark is covered by the session's key: an ID with it
// flipped is an unknown session.
func TestConstrainedMarkIsKeyed(t *testing.T) {
	ts := startServer(t, serverOpts{tight: func(string) bool { return true }})
	syn, hc, _ := rawSession(t, ts)
	flipped := syn.session
	flipped[15] ^= constrainedBit
	forged := synParams{session: flipped, key: syn.key}
	body := pollParams{hold: time.Second, ack: ackParams{limit: ConstrainedWindow}}.frame(true).AppendTo(nil)
	resp, _ := post(t, hc, ts.url+"/"+forged.sessionID(), syn.sessionKey(), body)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a session ID with its mark flipped got %d, want 404", resp.StatusCode)
	}
	if n := ts.srv.Sessions(); n != 0 {
		t.Fatalf("%d sessions made", n)
	}
}

// limits is the pipe's window and request-body limit now.
func (p *pipe) limits() (uint64, uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.window, p.bodyLimit
}
