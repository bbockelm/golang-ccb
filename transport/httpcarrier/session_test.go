package httpcarrier

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/transport/frame"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// bubbleServer is a Server driven by direct handler calls, for tests that run
// in a synctest bubble where its timers are fake.
type bubbleServer struct {
	srv   *Server
	held  atomic.Int64
	conns chan net.Conn
	done  chan struct{}
}

func newBubbleServer() *bubbleServer { return newBubbleServerVerifying(nil) }

// newBubbleServerVerifying is a bubbleServer that requires a token verify
// accepts; nil serves without one.
func newBubbleServerVerifying(verify wscarrier.TokenVerifier) *bubbleServer {
	b := &bubbleServer{conns: make(chan net.Conn, 4), done: make(chan struct{})}
	b.srv = Handler(ServerConfig{Admission: wscarrier.Admission{
		Path:    wscarrier.DefaultPath,
		Verify:  verify,
		Acquire: func(string) bool { b.held.Add(1); return true },
		Release: func(string) { b.held.Add(-1) },
		Deliver: func(ctx context.Context, c net.Conn) error {
			select {
			case b.conns <- c:
				return nil
			case <-b.done:
				return net.ErrClosed
			}
		},
		Done: b.done,
	}})
	return b
}

// bubbleSession names a session: its path, and the key its requests carry,
// and optionally the address requests come from and a bearer token.
type bubbleSession struct{ path, key, from, token string }

func (b *bubbleServer) post(t *testing.T, to bubbleSession, frames ...*frame.Frame) *httptest.ResponseRecorder {
	t.Helper()
	var body []byte
	for _, f := range frames {
		body = f.AppendTo(body)
	}
	req := httptest.NewRequest(http.MethodPost, to.path, bytes.NewReader(body))
	if to.key != "" {
		req.Header.Set(KeyHeader, to.key)
	}
	if to.from != "" {
		req.RemoteAddr = to.from
	}
	if to.token != "" {
		req.Header.Set("Authorization", "Bearer "+to.token)
	}
	rec := httptest.NewRecorder()
	b.srv.ServeHTTP(rec, req)
	return rec
}

func (b *bubbleServer) open(t *testing.T) bubbleSession {
	t.Helper()
	return b.openAs(t, bubbleSession{})
}

// syn sends a SYN as as describes (its source and token) and returns the
// answer.
func (b *bubbleServer) syn(t *testing.T, as bubbleSession) *httptest.ResponseRecorder {
	t.Helper()
	as.path = wscarrier.DefaultPath
	return b.post(t, as, &frame.Frame{Type: frame.SYN, Payload: synParams{version: protocolVersion, window: DefaultWindow}.encode()})
}

// openAs opens a session as as describes, which it then names.
func (b *bubbleServer) openAs(t *testing.T, as bubbleSession) bubbleSession {
	t.Helper()
	rec := b.syn(t, as)
	if rec.Code != http.StatusOK || rec.Header().Get(wscarrier.MarkerHeader) != "1" {
		t.Fatalf("SYN answered %d, marker %q", rec.Code, rec.Header().Get(wscarrier.MarkerHeader))
	}
	frames, err := decodeAll(rec.Body.Bytes())
	if err != nil || len(frames) != 1 || frames[0].Type != frame.SYN {
		t.Fatalf("SYN answer: %v %v", frames, err)
	}
	syn, err := decodeSyn(frames[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	return bubbleSession{path: wscarrier.DefaultPath + "/" + syn.sessionID(), key: syn.sessionKey(), from: as.from}
}

func pollFrame(hold time.Duration) *frame.Frame {
	return pollParams{hold: hold, ack: ackParams{limit: DefaultWindow}}.frame(false)
}

// A confirmed session with no request for twice its hold plus the slack
// expires: its pipe fails, and its slot is returned.
func TestSessionExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		sess := b.open(t)
		const hold = 5 * time.Second
		start := time.Now()
		b.post(t, sess, pollFrame(hold)) // held for the whole hold: nothing to send
		if held := time.Since(start); held != hold {
			t.Fatalf("an empty poll was held %s, want %s", held, hold)
		}
		conn := <-b.conns

		time.Sleep(2*hold + expirySlack - time.Second)
		synctest.Wait()
		if b.srv.Sessions() != 1 {
			t.Fatal("the session expired early")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if b.srv.Sessions() != 0 || b.held.Load() != 0 {
			t.Fatalf("after its lifetime: %d sessions, %d slots held", b.srv.Sessions(), b.held.Load())
		}
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, errSessionExpired) {
			t.Fatalf("Read on an expired session: %v", err)
		}
		if rec := b.post(t, sess, pollFrame(hold)); rec.Code != http.StatusNotFound {
			t.Fatalf("a poll on an expired session answered %d, want 404", rec.Code)
		}
	})
}

// A SYN whose answer the client never got leaves a session nobody will use. It
// is reclaimed quickly, and never reaches Accept.
func TestUnconfirmedSessionIsReclaimed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		b.open(t)
		time.Sleep(unconfirmedTTL + 2*time.Second)
		synctest.Wait()
		if b.srv.Sessions() != 0 || b.held.Load() != 0 {
			t.Fatalf("an unconfirmed session outlived its TTL: %d sessions, %d slots", b.srv.Sessions(), b.held.Load())
		}
		select {
		case <-b.conns:
			t.Fatal("an unconfirmed session was handed to Accept")
		default:
		}
	})
}

// A second poll while one is held ends the held one at once, so a client that
// gave up on a poll (one a proxy is still holding, say) is not left waiting
// for it.
func TestNewPollEndsTheHeldOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		sess := b.open(t)
		const hold = 20 * time.Second
		ended := make(chan time.Duration, 1)
		start := time.Now()
		go func() {
			b.post(t, sess, pollFrame(hold))
			ended <- time.Since(start)
		}()
		synctest.Wait() // the first poll is held

		second := make(chan struct{})
		go func() {
			b.post(t, sess, pollFrame(hold))
			close(second)
		}()
		synctest.Wait()
		select {
		case d := <-ended:
			if d >= hold {
				t.Fatalf("the superseded poll ran its full hold (%s)", d)
			}
		default:
			t.Fatal("the held poll did not end when a newer one arrived")
		}
		<-second
	})
}

// Data written while a poll is held goes out in that poll's response, and the
// response begins with the HEARTBEAT the client times.
func TestHeldPollCarriesDataAsItArrives(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		sess := b.open(t)
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- b.post(t, sess, pollFrame(10*time.Second)) }()
		conn := <-b.conns
		synctest.Wait()
		if _, err := conn.Write([]byte("downstream")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Second)
		rec := <-done
		frames, err := decodeAll(rec.Body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if len(frames) == 0 || frames[0].Type != frame.Heartbeat {
			t.Fatalf("a streamed response does not begin with a HEARTBEAT: %v", frames)
		}
		var data []byte
		for _, f := range frames {
			if f.Type == frame.DATA {
				data = append(data, f.Payload...)
			}
		}
		if string(data) != "downstream" {
			t.Fatalf("the held poll carried %q", data)
		}
	})
}

// Each session has a key, sent with every request after the SYN. A request
// with a wrong key, or none, is answered exactly as one for a session that
// does not exist, and leaves the session as it was: its held poll keeps
// holding, and its data is untouched.
func TestEachSessionHasAKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		sess := b.open(t)
		unknown := b.post(t, bubbleSession{path: wscarrier.DefaultPath + "/00000000000000000000000000000000", key: sess.key}, pollFrame(time.Second))

		held := make(chan struct{})
		go func() {
			b.post(t, sess, pollFrame(20*time.Second))
			close(held)
		}()
		conn := <-b.conns
		synctest.Wait()

		wrong := []byte(sess.key)
		wrong[0] ^= 1
		for _, key := range []string{"", string(wrong), sess.key[:len(sess.key)-2]} {
			rec := b.post(t, bubbleSession{path: sess.path, key: key},
				&frame.Frame{Type: frame.DATA, Payload: []byte("not from the client")},
				&frame.Frame{Type: frame.FIN, DataOff: 19},
				pollFrame(time.Second))
			if rec.Code != http.StatusNotFound || !bytes.Equal(rec.Body.Bytes(), unknown.Body.Bytes()) {
				t.Fatalf("key %q: answered %d %q, want the unknown-session answer %d %q", key, rec.Code, rec.Body.Bytes(), unknown.Code, unknown.Body.Bytes())
			}
		}
		synctest.Wait()
		select {
		case <-held:
			t.Fatal("a request without the session's key ended its held poll")
		default:
		}
		// The session's own data still arrives, and nothing else came first.
		b.post(t, sess, ackParams{limit: DefaultWindow}.frame(), &frame.Frame{Type: frame.DATA, Payload: []byte("from the client")})
		got := make([]byte, 64)
		n, err := conn.Read(got)
		if err != nil || string(got[:n]) != "from the client" {
			t.Fatalf("the session read %q, %v", got[:n], err)
		}
		<-held
	})
}

// Sessions not yet in use -- answered SYNs with no request since -- opened
// without a token have a limit of their own and a short lifetime, while each
// still holds a shared slot. There is no built-in share per address: behind a
// site proxy or an ingress every node arrives from one.
func TestSessionsNotYetInUseHaveTheirOwnLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		limit := pendingLimit(0)
		a := bubbleSession{from: "192.0.2.1:1000"}
		var opened []bubbleSession
		for range limit {
			opened = append(opened, b.openAs(t, a)) // all from one address
		}
		if b.srv.Unconfirmed() != limit || b.held.Load() != int64(limit) {
			t.Fatalf("%d sessions not in use, %d slots; want %d of each", b.srv.Unconfirmed(), b.held.Load(), limit)
		}
		for _, from := range []string{a.from, "198.51.100.1:1000"} {
			rec := b.syn(t, bubbleSession{from: from})
			if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
				t.Fatalf("a SYN past the limit answered %d (Retry-After %q), want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
			}
		}
		if b.held.Load() != int64(limit) {
			t.Fatal("a refused SYN took a slot")
		}

		// One goes into use: it leaves the limit and keeps its slot.
		b.post(t, opened[0], ackParams{limit: DefaultWindow}.frame())
		<-b.conns
		if b.srv.Unconfirmed() != limit-1 {
			t.Fatalf("%d sessions not in use after one's first request", b.srv.Unconfirmed())
		}
		b.openAs(t, a) // there is room again

		time.Sleep(unconfirmedTTL - time.Second)
		synctest.Wait()
		if b.srv.Unconfirmed() != limit {
			t.Fatal("sessions not in use were reclaimed before their lifetime")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if b.srv.Unconfirmed() != 0 || b.held.Load() != 1 || b.srv.Sessions() != 1 {
			t.Fatalf("after the lifetime: %d not in use, %d slots, %d sessions; want 0, 1, 1", b.srv.Unconfirmed(), b.held.Load(), b.srv.Sessions())
		}
		if unconfirmedTTL >= 30*time.Second {
			t.Fatalf("sessions not in use live %s; want well under the 30 s that held a slot before", unconfirmedTTL)
		}
	})
}

// The limit scales with the listener's session limit.
func TestPendingLimitScalesWithTheSessionLimit(t *testing.T) {
	for _, tc := range []struct{ maxSessions, want int }{
		{0, 64},
		{wscarrier.DefaultMaxSessions, 256},
		{10000, 2500},
	} {
		if got := pendingLimit(tc.maxSessions); got != tc.want {
			t.Errorf("pendingLimit(%d) = %d, want %d", tc.maxSessions, got, tc.want)
		}
	}
}

// Sessions opened with a verified token are bounded only by the listener's
// shared session limit, however many are not yet in use and from wherever.
func TestSessionsOpenedWithATokenAreNotLimitedWhilePending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServerVerifying(func(_ context.Context, tok string) (string, error) {
			if tok == "good" {
				return "pilot", nil
			}
			return "", errors.New("bad token")
		})
		defer close(b.done)
		overall := pendingLimit(0)
		as := bubbleSession{from: "192.0.2.1:1000", token: "good"}
		for range 2 * overall {
			b.openAs(t, as)
		}
		if b.srv.Unconfirmed() != 2*overall {
			t.Fatalf("%d sessions not in use, want %d", b.srv.Unconfirmed(), 2*overall)
		}
		time.Sleep(unconfirmedTTL + time.Second)
		synctest.Wait()
		if b.srv.Unconfirmed() != 0 || b.held.Load() != 0 {
			t.Fatalf("after the lifetime: %d not in use, %d slots", b.srv.Unconfirmed(), b.held.Load())
		}
	})
}

// The count of sessions not yet in use is exact on every way out: expiry,
// removal before a first request, a request without the key (which leaves
// the session as it was), removal after one, the listener closing, and a first
// request racing the session's removal.
func TestPendingCountIsExactOnEveryExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		b.open(t) // expires
		s2 := b.open(t)
		b.srv.remove(b.srv.lookup(s2.path[len(wscarrier.DefaultPath)+1:]), errors.New("test"))
		s3 := b.open(t)
		b.post(t, bubbleSession{path: s3.path, key: "00"}, ackParams{limit: DefaultWindow}.frame())
		if got := b.srv.Unconfirmed(); got != 2 {
			t.Fatalf("one expiring, one removed, one sent a wrong key: %d not in use, want 2", got)
		}
		s4 := b.open(t)
		b.post(t, s4, ackParams{limit: DefaultWindow}.frame())
		<-b.conns
		b.srv.remove(b.srv.lookup(s4.path[len(wscarrier.DefaultPath)+1:]), errors.New("test"))
		time.Sleep(unconfirmedTTL + 2*time.Second)
		synctest.Wait()
		if got := b.srv.Unconfirmed(); got != 0 {
			t.Fatalf("after expiry: %d not in use, want 0", got)
		}
		b.open(t)
		b.open(t)
		close(b.done)
		synctest.Wait()
		if got := b.srv.Unconfirmed(); got != 0 || b.held.Load() != 0 {
			t.Fatalf("after the listener closed: %d not in use, %d slots", got, b.held.Load())
		}
		if b.srv.pending != 0 {
			t.Fatalf("the limit's accounting left %d pending", b.srv.pending)
		}
	})

	b := newBubbleServer()
	defer close(b.done)
	go func() {
		for range b.conns {
		}
	}()
	for range 2000 {
		s := b.open(t)
		sess := b.srv.lookup(s.path[len(wscarrier.DefaultPath)+1:])
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); b.post(t, s, ackParams{limit: DefaultWindow}.frame()) }()
		go func() { defer wg.Done(); b.srv.remove(sess, errors.New("race")) }()
		wg.Wait()
	}
	eventually(t, 5*time.Second, "every raced session to be counted out", func() bool { return b.srv.Unconfirmed() == 0 })
	b.srv.pendMu.Lock()
	defer b.srv.pendMu.Unlock()
	if b.srv.pending != 0 {
		t.Fatalf("after 2000 first-request/removal races: %d pending", b.srv.pending)
	}
}

// A request without the session's key does not move the session's clock: a
// session that hears only such requests still expires on time.
func TestRequestsWithoutTheKeyDoNotKeepASessionAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		s := b.open(t)
		b.post(t, s, pollFrame(time.Second))
		<-b.conns
		start := time.Now()
		for time.Since(start) < 2*time.Second+expirySlack+5*time.Second {
			b.post(t, bubbleSession{path: s.path, key: "ff" + s.key[2:]}, ackParams{limit: DefaultWindow}.frame())
			time.Sleep(time.Second)
		}
		synctest.Wait()
		if b.srv.Sessions() != 0 {
			t.Fatal("requests without the key kept the session alive")
		}
	})
}

// The key also travels in a KEY frame leading each request's body, so a path
// that drops headers it does not know still works.
func TestTheKeyAlsoTravelsInTheBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		s := b.open(t)
		raw, _ := hex.DecodeString(s.key)
		keyFrame := &frame.Frame{Type: frame.KEY, Payload: raw}
		rec := b.post(t, bubbleSession{path: s.path}, keyFrame, ackParams{limit: DefaultWindow}.frame(), &frame.Frame{Type: frame.DATA, Payload: []byte("no header")})
		if rec.Code != http.StatusOK {
			t.Fatalf("a request carrying its key only in the body answered %d", rec.Code)
		}
		conn := <-b.conns
		got := make([]byte, 16)
		if n, err := conn.Read(got); err != nil || string(got[:n]) != "no header" {
			t.Fatalf("read %q, %v", got[:n], err)
		}
		wrong := append([]byte(nil), raw...)
		wrong[0] ^= 1
		if rec := b.post(t, bubbleSession{path: s.path}, &frame.Frame{Type: frame.KEY, Payload: wrong}, ackParams{limit: DefaultWindow}.frame()); rec.Code != http.StatusNotFound {
			t.Fatalf("a wrong key in the body answered %d, want 404", rec.Code)
		}
	})
}

// slowReader delivers its bytes only after delay: a request whose body takes a
// while to arrive.
type slowReader struct {
	b     []byte
	delay time.Duration
	done  bool
}

func (r *slowReader) Read(p []byte) (int, error) {
	if !r.done {
		time.Sleep(r.delay)
		r.done = true
	}
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// A first request whose body takes longer than a session's lifetime to arrive
// keeps the session alive while it does: the session is in use from the moment
// a request carrying its key arrives.
func TestSlowFirstBodyKeepsTheSessionAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		s := b.open(t)
		body := ackParams{limit: DefaultWindow}.frame().AppendTo(nil)
		req := httptest.NewRequest(http.MethodPost, s.path, &slowReader{b: body, delay: unconfirmedTTL + 3*time.Second})
		req.Header.Set(KeyHeader, s.key)
		rec := httptest.NewRecorder()
		b.srv.ServeHTTP(rec, req)
		synctest.Wait()
		if rec.Code != http.StatusOK {
			t.Fatalf("the slow first request answered %d", rec.Code)
		}
		select {
		case <-b.conns:
		default:
			t.Fatalf("the session expired while its first request's body arrived (sessions %d)", b.srv.Sessions())
		}
	})
}

// SYN bodies are limited to a few KiB.
func TestSYNBodiesAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		syn := &frame.Frame{Type: frame.SYN, Payload: synParams{version: protocolVersion, window: DefaultWindow}.encode()}
		pad := &frame.Frame{Type: frame.Heartbeat, Payload: make([]byte, maxSynBody)}
		if rec := b.post(t, bubbleSession{path: wscarrier.DefaultPath}, syn, pad); rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("a SYN with a %d-byte body answered %d, want 413", maxSynBody+len(pad.Payload), rec.Code)
		}
		if b.srv.Sessions() != 0 || b.held.Load() != 0 {
			t.Fatal("an oversized SYN opened a session")
		}
	})
}

// The HEARTBEAT interval a client asks for has a floor.
func TestHeartbeatIntervalHasAFloor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		s := b.open(t)
		const hold = 2 * time.Second
		rec := b.post(t, s, pollParams{hold: hold, ack: ackParams{limit: DefaultWindow}, beat: time.Millisecond}.frame(false))
		frames, err := decodeAll(rec.Body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		beats := 0
		for _, f := range frames {
			if f.Type == frame.Heartbeat {
				beats++
			}
		}
		const floor = 100 * time.Millisecond
		if limit := int(hold/floor) + 1; beats > limit {
			t.Fatalf("%d HEARTBEATs in a %s poll asking for one every 1 ms; want at most %d", beats, hold, limit)
		}
	})
}

// A Retry-After too large for a time.Duration is recorded as an hour, not as
// a negative or wrapped wait.
func TestRetryAfterIsCapped(t *testing.T) {
	for _, h := range []string{"9223372036", "18446744073"} {
		resp := &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{}}
		resp.Header.Set(wscarrier.MarkerHeader, "1")
		resp.Header.Set("Retry-After", h)
		var se *StatusError
		if !errors.As(statusError("https://broker/ccb/tunnel", resp, nil), &se) {
			t.Fatalf("Retry-After %s: not a StatusError", h)
		}
		if want := time.Duration(maxRetryAfterSecs) * time.Second; se.RetryAfter != want {
			t.Errorf("Retry-After %s recorded as %v, want %v", h, se.RetryAfter, want)
		}
	}
}
