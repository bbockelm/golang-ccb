package wscarrier

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingAdmit is an Admit that issues tickets recording their reports,
// or refuses with refuse when it is set.
type recordingAdmit struct {
	mu       sync.Mutex
	remotes  []string
	tickets  []*recTicket
	refuse   error
	rejected []Rejection
	changed  chan struct{}
}

func newRecordingAdmit() *recordingAdmit { return &recordingAdmit{changed: make(chan struct{}, 64)} }

type recTicket struct {
	r           *recordingAdmit
	authorized  int
	done        int
	established int
}

func (t *recTicket) Established() { t.r.mu.Lock(); t.established++; t.r.mu.Unlock(); t.r.notify() }
func (t *recTicket) Authorized()  { t.r.mu.Lock(); t.authorized++; t.r.mu.Unlock(); t.r.notify() }
func (t *recTicket) Done()        { t.r.mu.Lock(); t.done++; t.r.mu.Unlock(); t.r.notify() }

func (r *recordingAdmit) notify() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

func (r *recordingAdmit) admit(remote string) (Ticket, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.remotes = append(r.remotes, remote)
	if r.refuse != nil {
		return nil, r.refuse
	}
	t := &recTicket{r: r}
	r.tickets = append(r.tickets, t)
	return t, nil
}

func (r *recordingAdmit) reject(_ string, why Rejection) {
	r.mu.Lock()
	r.rejected = append(r.rejected, why)
	r.mu.Unlock()
	r.notify()
}

// waitFor waits until cond, read under the lock, holds.
func (r *recordingAdmit) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		r.mu.Lock()
		ok := cond()
		r.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-r.changed:
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// waitErr is an admission refusal with its own Retry-After.
type waitErr struct{ d time.Duration }

func (e waitErr) Error() string             { return "locked out" }
func (e waitErr) RetryAfter() time.Duration { return e.d }

func TestRetryAfterOf(t *testing.T) {
	if d := RetryAfterOf(errors.New("plain")); d != DefaultRetryAfter {
		t.Errorf("a plain error gave %v, want the default", d)
	}
	if d := RetryAfterOf(waitErr{42 * time.Second}); d != 42*time.Second {
		t.Errorf("an error naming 42s gave %v", d)
	}
	wrapped := errors.Join(errors.New("context"), waitErr{7 * time.Second})
	if d := RetryAfterOf(wrapped); d != 7*time.Second {
		t.Errorf("a wrapped error naming 7s gave %v", d)
	}
	h := http.Header{}
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{{0, "1"}, {1500 * time.Millisecond, "2"}, {30 * time.Second, "30"}, {48 * time.Hour, "3600"}} {
		SetRetryAfter(h, tc.d)
		if got := h.Get("Retry-After"); got != tc.want {
			t.Errorf("SetRetryAfter(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

// Admit runs once per upgrade with the request's peer address; the ticket is
// told when the pipe is authorized and when it closes.
func TestAdmitTicketFollowsThePipe(t *testing.T) {
	ra := newRecordingAdmit()
	ln, base := listenLocal(t, ListenConfig{AllowUnauthenticated: true, Admit: ra.admit})
	c, err := dialUnauth(t, base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { go c.Close() }()
	s := acceptOne(t, ln)
	ra.mu.Lock()
	if len(ra.remotes) != 1 || !strings.HasPrefix(ra.remotes[0], "127.0.0.1:") {
		t.Fatalf("Admit saw %v, want one call from 127.0.0.1", ra.remotes)
	}
	tk := ra.tickets[0]
	ra.mu.Unlock()
	if got := s.(Ticketed).Ticket(); got != Ticket(tk) {
		t.Fatalf("the pipe carries %v, not the ticket Admit issued", got)
	}
	s.(authorizer).Authorize()
	s.(authorizer).Authorize()
	ra.waitFor(t, "authorization", func() bool { return tk.authorized == 1 })
	go s.Close() // a WebSocket close waits for its peer's
	ra.waitFor(t, "the close", func() bool { return tk.done == 1 })
	ra.mu.Lock()
	defer ra.mu.Unlock()
	if tk.authorized != 1 || tk.done != 1 || tk.established != 1 {
		t.Fatalf("ticket established %d times, authorized %d times and done %d times, want once each",
			tk.established, tk.authorized, tk.done)
	}
}

// With a token, the pipe is authorized as soon as the token is verified.
func TestAdmitTicketAuthorizedByToken(t *testing.T) {
	ra := newRecordingAdmit()
	ln, base := listenLocal(t, ListenConfig{Verify: staticVerifier("good"), Admit: ra.admit})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{URL: base, Token: "good", Proxy: NoProxy})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { go c.Close() }()
	acceptOne(t, ln)
	ra.waitFor(t, "authorization", func() bool { return len(ra.tickets) == 1 && ra.tickets[0].authorized == 1 })
}

// A refused peer gets 503 with the refusal's Retry-After, and is not asked
// for its token; a pipe admitted and then refused for want of a session slot
// returns its ticket.
func TestAdmitRefusal(t *testing.T) {
	t.Run("refused by Admit", func(t *testing.T) {
		ra := newRecordingAdmit()
		ra.refuse = waitErr{90 * time.Second}
		verified := false
		verify := func(context.Context, string) (string, error) { verified = true; return "x", nil }
		_, base := listenLocal(t, ListenConfig{Verify: verify, Admit: ra.admit})
		resp := upgradeRequest(t, base, "good")
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "90" {
			t.Fatalf("got %d Retry-After %q, want 503 with 90", resp.StatusCode, resp.Header.Get("Retry-After"))
		}
		if resp.Header.Get(MarkerHeader) != "1" {
			t.Fatal("the refusal does not carry the broker's marker")
		}
		if verified {
			t.Fatal("the token of a refused peer was checked")
		}
	})
	t.Run("sessions full", func(t *testing.T) {
		ra := newRecordingAdmit()
		ln, base := listenLocal(t, ListenConfig{AllowUnauthenticated: true, MaxSessions: 1, Admit: ra.admit})
		c, err := dialUnauth(t, base)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { go c.Close() }()
		acceptOne(t, ln)
		if _, err := dialUnauth(t, base); err == nil {
			t.Fatal("a second pipe was admitted past MaxSessions = 1")
		}
		ra.waitFor(t, "the refused pipe's ticket", func() bool { return len(ra.tickets) == 2 && ra.tickets[1].done == 1 })
		ra.mu.Lock()
		defer ra.mu.Unlock()
		if ra.tickets[0].established != 1 || ra.tickets[1].established != 0 {
			t.Fatalf("established: the accepted pipe %d times, the refused one %d times; want once and never",
				ra.tickets[0].established, ra.tickets[1].established)
		}
	})
	t.Run("token missing or refused", func(t *testing.T) {
		ra := newRecordingAdmit()
		verify := func(_ context.Context, tok string) (string, error) {
			if tok != "good" {
				return "", errors.New("bad token")
			}
			return "x", nil
		}
		_, base := listenLocal(t, ListenConfig{Verify: verify, Admit: ra.admit})
		for _, tok := range []string{"", "bad"} {
			resp := upgradeRequest(t, base, tok)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("token %q: %d, want 401", tok, resp.StatusCode)
			}
		}
		ra.waitFor(t, "the refused pipes' tickets", func() bool {
			return len(ra.tickets) == 2 && ra.tickets[0].done == 1 && ra.tickets[1].done == 1
		})
		ra.mu.Lock()
		defer ra.mu.Unlock()
		for i, tk := range ra.tickets {
			if tk.established != 0 {
				t.Fatalf("refused pipe %d was reported established", i)
			}
		}
	})
}

// Carrier requests refused for their token are reported, by kind; a request
// that is no carrier attempt is not.
func TestRejectedRequests(t *testing.T) {
	ra := newRecordingAdmit()
	_, base := listenLocal(t, ListenConfig{Verify: staticVerifier("good"), Admit: ra.admit, Rejected: ra.reject})
	if resp := upgradeRequest(t, base, "wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a bad token got %d", resp.StatusCode)
	}
	if resp := upgradeRequest(t, base, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a missing token got %d", resp.StatusCode)
	}
	resp, err := http.Get(strings.Replace(base, "ws://", "http://", 1))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	// The GET with neither a token nor an upgrade -- a health check -- is
	// answered and not reported. A fourth, reported request marks that the
	// GET has been handled.
	if a := upgradeRequest(t, base, "wrong"); a.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a bad token got %d", a.StatusCode)
	}
	ra.waitFor(t, "three rejections", func() bool { return len(ra.rejected) == 3 })
	ra.mu.Lock()
	defer ra.mu.Unlock()
	want := []Rejection{RejectBadToken, RejectNoToken, RejectBadToken}
	for i, w := range want {
		if ra.rejected[i] != w {
			t.Errorf("rejection %d = %v, want %v", i, ra.rejected[i], w)
		}
	}
	for i, tk := range ra.tickets {
		if tk.done != 1 || tk.authorized != 0 {
			t.Errorf("ticket %d: authorized %d done %d, want returned unauthorized", i, tk.authorized, tk.done)
		}
	}
}

// upgradeAnswer is the status and headers a request was answered with.
type upgradeAnswer struct {
	StatusCode int
	Header     http.Header
}

// upgradeRequest sends a WebSocket upgrade request to base with token (none
// when empty) and returns the answer.
func upgradeRequest(t *testing.T, base, token string) upgradeAnswer {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, strings.Replace(base, "ws://", "http://", 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return upgradeAnswer{StatusCode: resp.StatusCode, Header: resp.Header}
}

var _ Ticketed = (*connWrap)(nil)

// staticVerifier accepts exactly the token good.
func staticVerifier(good string) TokenVerifier {
	return func(_ context.Context, token string) (string, error) {
		if token != good {
			return "", errors.New("bad token")
		}
		return "node", nil
	}
}

// Refusals for capacity are given times spread on the listener's schedule
// for the limit that refused them: at the session limit, the session
// schedule; for an Admit refusal that is Busy, the schedule for pipes not
// yet authorized.
func TestBusyRetryAfterIsScheduled(t *testing.T) {
	clk := newFakeClock()
	ra := newRecordingAdmit()
	ln, base := listenLocal(t, ListenConfig{AllowUnauthenticated: true, MaxSessions: 1, Admit: ra.admit, Clock: clk.now})
	c, err := dialUnauth(t, base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { go c.Close() }()
	acceptOne(t, ln)
	// One place, no hold measured yet: the schedule's floor rate.
	gap := spacing(minAdmitRate)
	for i := range 20 {
		a := upgradeRequest(t, base, "")
		if a.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("upgrade %d past the session limit got %d", i, a.StatusCode)
		}
		d := time.Second + time.Duration(i)*gap
		if got, want := a.Header.Get("Retry-After"), strconv.FormatInt(int64((d+time.Second-1)/time.Second), 10); got != want {
			t.Fatalf("refusal %d: Retry-After %q, want %q", i, got, want)
		}
	}
	ra.mu.Lock()
	ra.refuse = busyErr{}
	ra.mu.Unlock()
	if a := upgradeRequest(t, base, ""); a.Header.Get("Retry-After") != "1" {
		t.Fatalf("a busy Admit refusal got Retry-After %q, want 1 from the unauthorized schedule", a.Header.Get("Retry-After"))
	}
}

type busyErr struct{}

func (busyErr) Error() string { return "at its cap" }
func (busyErr) Busy() bool    { return true }

// A dial refused by the broker reports its Retry-After; a 503 from something
// else in the path does not count as the broker's.
func TestDialReportsBrokerRetryAfter(t *testing.T) {
	ra := newRecordingAdmit()
	ra.refuse = waitErr{90 * time.Second}
	_, base := listenLocal(t, ListenConfig{AllowUnauthenticated: true, Admit: ra.admit})
	_, err := dialUnauth(t, base)
	var de *DialError
	if !errors.As(err, &de) || de.BrokerRetryAfter() != 90*time.Second {
		t.Fatalf("Dial = %v, want the broker's Retry-After of 90s", err)
	}

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer proxy.Close()
	_, err = dialUnauth(t, strings.Replace(proxy.URL, "http://", "ws://", 1)+DefaultPath)
	if !errors.As(err, &de) || de.RetryAfter != 30*time.Second || de.BrokerRetryAfter() != 0 {
		t.Fatalf("Dial = %v (%+v), want a Retry-After of 30s that is not the broker's", err, de)
	}
}

// fakeClock is a clock the test moves.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

// A message over the read limit from a peer not yet authorized is reported
// as too large, once; from an authorized peer it is not.
func TestTooLargeMessageRejected(t *testing.T) {
	ra := newRecordingAdmit()
	ln, base := listenLocal(t, ListenConfig{AllowUnauthenticated: true, ReadLimit: 1024, Admit: ra.admit, Rejected: ra.reject})
	for _, authorize := range []bool{false, true} {
		c, err := dialUnauth(t, base)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { go c.Close() }()
		s := acceptOne(t, ln)
		if authorize {
			s.(authorizer).Authorize()
		}
		go func() { _, _ = c.Write(make([]byte, 4096)) }()
		buf := make([]byte, 8192)
		var rerr error
		for rerr == nil {
			_, rerr = s.Read(buf)
		}
		_, _ = s.Read(buf) // a second failed read reports nothing more
	}
	ra.mu.Lock()
	defer ra.mu.Unlock()
	if len(ra.rejected) != 1 || ra.rejected[0] != RejectTooLarge {
		t.Fatalf("rejections %v, want one too_large for the unauthorized pipe only", ra.rejected)
	}
}

// Refusals at a source's own MaxPerSource are spread on that source's
// schedule, not the session limit's: one source over its cap does not set
// the Retry-After every other source is told.
func TestPerSourceSessionCapHasItsOwnSchedule(t *testing.T) {
	clk := newFakeClock()
	ln, base := listenLocal(t, ListenConfig{AllowUnauthenticated: true, MaxSessions: 100, MaxPerSource: 1, Clock: clk.now})
	c, err := dialUnauth(t, base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { go c.Close() }()
	acceptOne(t, ln)
	var last string
	for i := range 20 {
		a := upgradeRequest(t, base, "")
		if a.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("upgrade %d past the per-source cap got %d", i, a.StatusCode)
		}
		last = a.Header.Get("Retry-After")
	}
	if last == "1" {
		t.Fatal("the source's refusals were not spread on its schedule")
	}
	if d := ln.sessionSched.RetryAfter(); d != MinRetryAfter {
		t.Fatalf("after one source's refusals at its own cap, the session limit would tell any other source %v", d)
	}
}
