package httpcarrier

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/frame"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// After the clock steps back by more than an ID's lifetime, the IDs used
// meanwhile expire in seconds prune has already passed. They are still
// forgotten once expired, so they do not hold the set full.
func TestUsedIDsForgottenAfterTheClockStepsBack(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	u := newUsedIDs(3, t0)
	u.prune(t0.Add(100 * time.Second))
	stepped := t0.Add(40 * time.Second) // the clock went back 60 s
	for i := range 3 {
		u.add(fmt.Sprintf("id%d", i), stepped.Add(sessionIDLifetime))
	}
	if !u.has("id0") {
		t.Fatal("an ID added after the clock stepped back is not held")
	}
	// The janitor prunes once a second, as it does in the broker.
	for sec := 101; sec <= 200; sec++ {
		u.prune(t0.Add(time.Duration(sec) * time.Second))
	}
	if u.len() != 0 || u.full() {
		t.Errorf("long after their expiry, %d IDs are still held (full=%v)", u.len(), u.full())
	}
}

// The clock set long after the broker started (a host without a clock reads
// 1970 at boot) costs one prune in proportion to the IDs held, not to the
// seconds in between, and forgets what expired.
func TestUsedIDsPruneAfterALargeClockStep(t *testing.T) {
	u := newUsedIDs(10, time.Unix(0, 0))
	u.add("old", time.Unix(30, 0))
	now := time.Unix(1_800_000_000, 0)
	start := time.Now()
	if n := u.prune(now); n != 1 {
		t.Errorf("prune visited %d IDs, want 1", n)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("prune after a 57-year clock step took %s", d)
	}
	if u.has("old") || u.len() != 0 {
		t.Error("the expired ID is still held")
	}
	// Pruning carries on second by second from the new time.
	u.add("new", now.Add(sessionIDLifetime))
	u.prune(now.Add(sessionIDLifetime))
	if !u.has("new") {
		t.Error("an ID was forgotten in its expiry second")
	}
	u.prune(now.Add(sessionIDLifetime + time.Second))
	if u.has("new") {
		t.Error("an ID outlived its expiry second")
	}
}

// An ID expiring further ahead than an ID issued now would -- issued before
// the clock stepped back -- does not start a session.
func TestSessionIDFromBeforeAClockStepBack(t *testing.T) {
	s := startServer(t, serverOpts{}).srv
	id := newSessionID(time.Now().Add(sessionIDLifetime + time.Minute))
	_, err := s.create(fmt.Sprintf("%x", id), id[:], s.sessionKey(id[:]), httptest.NewRequest(http.MethodPost, "/", nil))
	if !errors.Is(err, errSessionUnknown) {
		t.Errorf("an ID expiring %s ahead: %v, want errSessionUnknown", sessionIDLifetime+time.Minute, err)
	}
}

// A first request refused 503 with a Retry-After longer than Grace fails the
// pipe at once, neither waiting out Grace nor retrying early, and the pipe
// reports the broker's ask.
func TestRetryAfterDoesNotOutlastGrace(t *testing.T) {
	var key [sessionKeyLen]byte
	id := newSessionID(time.Now().Add(time.Minute))
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(wscarrier.MarkerHeader, "1")
		_, _ = io.Copy(io.Discard, r.Body)
		if strings.TrimSuffix(r.URL.Path, "/") == wscarrier.DefaultPath {
			ans := synParams{version: protocolVersion, window: DefaultWindow, maxBody: DefaultUnauthMaxBody, session: id, key: key}
			_, _ = w.Write((&frame.Frame{Type: frame.SYN, Payload: ans.encode()}).AppendTo(nil))
			return
		}
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(errorFrame("busy").AppendTo(nil))
	}))
	t.Cleanup(hs.Close)
	dialed := time.Now()
	c := dial(t, &testServer{url: hs.URL + wscarrier.DefaultPath}, DialConfig{Grace: 30 * time.Second, Hold: time.Second})
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	start := time.Now()
	_, err := c.Read(make([]byte, 1))
	if !strings.Contains(fmt.Sprint(err), "past this pipe's grace") {
		t.Errorf("Read returned %v after %s, want the pipe failed on the broker's ask", err, time.Since(start).Round(100*time.Millisecond))
	}
	nb := asClient(t, c).BrokerNotBefore()
	if nb.Before(dialed.Add(time.Hour)) || nb.After(time.Now().Add(time.Hour)) {
		t.Errorf("the failed pipe says no new session before %v, want an hour after the refusal (after %v)", nb, dialed.Add(time.Hour))
	}
}

// An ID whose expiry second prune has already passed -- the clock was ahead
// when the janitor ran, then stepped back -- does not start a session, since
// the set may have forgotten it.
func TestSessionIDWhoseExpiryWasPruned(t *testing.T) {
	s := startServer(t, serverOpts{}).srv
	id := newSessionID(time.Now().Add(sessionIDLifetime))
	s.mu.Lock()
	s.used.prune(time.Now().Add(sessionIDLifetime + 5*time.Second)) // the clock was ahead
	s.mu.Unlock()
	_, err := s.create(fmt.Sprintf("%x", id), id[:], s.sessionKey(id[:]), httptest.NewRequest(http.MethodPost, "/", nil))
	if !errors.Is(err, errSessionUnknown) {
		t.Errorf("an ID whose expiry second was already pruned: %v, want errSessionUnknown", err)
	}
}
