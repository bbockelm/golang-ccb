package httpcarrier

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// admitRecorder issues tickets that record their reports, and records the
// listener's other hooks.
type admitRecorder struct {
	mu       sync.Mutex
	remotes  []string
	tickets  []*admitTicket
	refuse   error
	screened []string
	screen   error
	rejected []wscarrier.Rejection
}

type admitTicket struct {
	r                *admitRecorder
	authorized, done int
}

func (t *admitTicket) Authorized() { t.r.mu.Lock(); t.authorized++; t.r.mu.Unlock() }
func (t *admitTicket) Done()       { t.r.mu.Lock(); t.done++; t.r.mu.Unlock() }

func (r *admitRecorder) opts(o serverOpts) serverOpts {
	o.admit = func(remote string) (wscarrier.Ticket, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.remotes = append(r.remotes, remote)
		if r.refuse != nil {
			return nil, r.refuse
		}
		t := &admitTicket{r: r}
		r.tickets = append(r.tickets, t)
		return t, nil
	}
	o.screen = func(remote string) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.screened = append(r.screened, remote)
		return r.screen
	}
	o.rejected = func(_ string, why wscarrier.Rejection) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.rejected = append(r.rejected, why)
	}
	return o
}

func (r *admitRecorder) locked(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f()
}

// lockedOut is a refusal naming its own Retry-After.
type lockedOut struct{ d time.Duration }

func (e lockedOut) Error() string             { return "locked out" }
func (e lockedOut) RetryAfter() time.Duration { return e.d }

// A session is admitted once, at its first request, however many requests it
// makes after; its ticket is told when its peer is authorized and when it
// ends. The SYN is screened, not admitted.
func TestSessionAdmittedOnce(t *testing.T) {
	ar := &admitRecorder{}
	ts := startServer(t, ar.opts(serverOpts{}))
	c := dial(t, ts, DialConfig{})
	s := ts.accept(t)
	go echo(s)
	for i := range 5 {
		roundTrip(t, c, randomBytes(uint64(i), 4096), 10*time.Second)
	}
	if n := ts.requests.Load(); n < 5 {
		t.Fatalf("only %d session requests were made; the test needs several", n)
	}
	s.(interface{ Authorize() }).Authorize()
	s.(interface{ Authorize() }).Authorize()
	ar.locked(func() {
		if len(ar.remotes) != 1 || len(ar.tickets) != 1 {
			t.Fatalf("Admit ran %d times for one session, want once", len(ar.remotes))
		}
		if !strings.HasPrefix(ar.remotes[0], "127.0.0.1:") {
			t.Fatalf("Admit saw %q, want the request's peer address", ar.remotes[0])
		}
		if len(ar.screened) != 1 {
			t.Fatalf("the SYN was screened %d times, want once", len(ar.screened))
		}
		if ar.tickets[0].authorized != 1 {
			t.Fatalf("the ticket was told of authorization %d times, want once", ar.tickets[0].authorized)
		}
	})
	if got := s.(wscarrier.Ticketed).Ticket(); got != wscarrier.Ticket(ar.tickets[0]) {
		t.Fatalf("the session's pipe carries %v, not its ticket", got)
	}
	_ = c.Close()
	_ = s.Close()
	eventually(t, 10*time.Second, "the ticket to be returned", func() bool {
		done := 0
		ar.locked(func() { done = ar.tickets[0].done })
		return done == 1
	})
}

// With a token, a session's ticket is authorized when the session is made.
func TestSessionTicketAuthorizedByToken(t *testing.T) {
	ar := &admitRecorder{}
	ts := startServer(t, ar.opts(serverOpts{verify: func(context.Context, string) (string, error) { return "node", nil }}))
	dial(t, ts, DialConfig{Token: "good"})
	ts.accept(t)
	ar.locked(func() {
		if len(ar.tickets) != 1 || ar.tickets[0].authorized != 1 {
			t.Fatalf("tickets %v: want one, authorized", ar.tickets)
		}
	})
}

// A screened-out peer's SYN is answered 503 with the refusal's Retry-After,
// which Dial reports rather than retrying past its budget.
func TestScreenRefusesSyn(t *testing.T) {
	ar := &admitRecorder{screen: lockedOut{10 * time.Minute}}
	ts := startServer(t, ar.opts(serverOpts{}))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := Dial(ctx, DialConfig{URL: ts.url, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusServiceUnavailable || !se.FromBroker {
		t.Fatalf("Dial = %v, want the broker's 503", err)
	}
	if se.RetryAfter != 10*time.Minute {
		t.Fatalf("Retry-After = %v, want 10m", se.RetryAfter)
	}
	ar.locked(func() {
		if len(ar.remotes) != 0 {
			t.Fatal("a screened-out peer was admitted")
		}
	})
}

// A first request Admit refuses is answered 503 with the refusal's
// Retry-After, and no session is made.
func TestAdmitRefusesFirstRequest(t *testing.T) {
	ar := &admitRecorder{refuse: lockedOut{42 * time.Second}}
	ts := startServer(t, ar.opts(serverOpts{}))
	cfg := resolveDial(DialConfig{URL: ts.url, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	hc, _ := httpClient(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	syn, err := openSession(ctx, cfg, hc)
	if err != nil {
		t.Fatal(err)
	}
	body := pollParams{hold: time.Second, ack: ackParams{limit: uint64(cfg.Window)}}.frame(true).AppendTo(nil)
	req, err := newRequest(ctx, ts.url+"/"+syn.sessionID(), syn.sessionKey(), body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "42" {
		t.Fatalf("first request got %d Retry-After %q, want 503 with 42", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if !bytes.Contains(b, []byte("locked out")) {
		t.Fatalf("the refusal does not say why: %q", b)
	}
	if n := ts.srv.Sessions(); n != 0 {
		t.Fatalf("%d sessions held after a refused first request", n)
	}
	if n := ts.held.Load(); n != 0 {
		t.Fatalf("%d session slots held after a refused first request", n)
	}
}

// SYNs refused for their token, or for not being SYNs, are reported by kind.
func TestSynRejections(t *testing.T) {
	ar := &admitRecorder{}
	ts := startServer(t, ar.opts(serverOpts{verify: func(_ context.Context, tok string) (string, error) {
		if tok != "good" {
			return "", errors.New("bad token")
		}
		return "node", nil
	}}))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, tok := range []string{"wrong", ""} {
		_, err := Dial(ctx, DialConfig{URL: ts.url, Token: tok, Proxy: wscarrier.NoProxy})
		var se *StatusError
		if !errors.As(err, &se) || se.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token %q: Dial = %v, want 401", tok, err)
		}
	}
	resp, err := http.Post(ts.url, contentType, strings.NewReader("not a frame"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a malformed SYN got %d, want 400", resp.StatusCode)
	}
	ar.locked(func() {
		want := []wscarrier.Rejection{wscarrier.RejectBadToken, wscarrier.RejectNoToken, wscarrier.RejectNotCarrier}
		if len(ar.rejected) != len(want) {
			t.Fatalf("rejections %v, want %v", ar.rejected, want)
		}
		for i, w := range want {
			if ar.rejected[i] != w {
				t.Errorf("rejection %d = %v, want %v", i, ar.rejected[i], w)
			}
		}
		if len(ar.remotes) != 0 {
			t.Error("a refused SYN was admitted")
		}
	})
}

// Once a session's peer is authorized, each of its requests asks for the
// connection it came on to get an authorized pipe's socket buffers; before,
// none does.
func TestAuthorizedSessionRaisesBuffers(t *testing.T) {
	var raised atomic.Int64
	ts := startServer(t, serverOpts{raise: func(ctx context.Context) {
		if ctx == nil {
			t.Error("RaiseBuffers was given no request context")
		}
		raised.Add(1)
	}})
	c := dial(t, ts, DialConfig{Hold: time.Second})
	s := ts.accept(t)
	go echo(s)
	roundTrip(t, c, []byte("before"), 10*time.Second)
	if n := raised.Load(); n != 0 {
		t.Fatalf("buffers raised %d times before authorization", n)
	}
	s.(interface{ Authorize() }).Authorize()
	roundTrip(t, c, []byte("after"), 10*time.Second)
	eventually(t, 10*time.Second, "a request to raise its connection's buffers", func() bool { return raised.Load() > 0 })
}
