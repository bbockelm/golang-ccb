package httpcarrier

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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
	srv    *Server
	held   atomic.Int64
	unauth atomic.Int64 // places held among sessions not yet authorized
	full   atomic.Bool  // HoldUnauthorized refuses while set
	refuse atomic.Bool  // Acquire refuses while set
	conns  chan net.Conn
	done   chan struct{}
}

func newBubbleServer() *bubbleServer { return newBubbleServerVerifying(nil) }

// newBubbleServerVerifying is a bubbleServer that requires a token verify
// accepts; nil serves without one.
func newBubbleServerVerifying(verify wscarrier.TokenVerifier) *bubbleServer {
	b := &bubbleServer{conns: make(chan net.Conn, 4), done: make(chan struct{})}
	b.srv = Handler(ServerConfig{Admission: wscarrier.Admission{
		Path:   wscarrier.DefaultPath,
		Verify: verify,
		Acquire: func(string) bool {
			if b.refuse.Load() {
				return false
			}
			b.held.Add(1)
			return true
		},
		Release: func(string) { b.held.Add(-1) },
		HoldUnauthorized: func() bool {
			if b.full.Load() {
				return false
			}
			b.unauth.Add(1)
			return true
		},
		FreeUnauthorized: func() { b.unauth.Add(-1) },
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

// A request without the session's key does not move the session's clock: a
// session that hears only such requests still expires on time.
func TestRequestsWithoutTheKeyDoNotKeepASessionAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		s := b.open(t)
		b.post(t, s, pollFrame(time.Second))
		<-b.conns
		wrong := []byte(s.key)
		wrong[0] ^= 1 // never the session's key, whatever it is
		start := time.Now()
		for time.Since(start) < 2*time.Second+expirySlack+5*time.Second {
			b.post(t, bubbleSession{path: s.path, key: string(wrong)}, ackParams{limit: DefaultWindow}.frame())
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

// A first request whose body takes longer than a session ID's lifetime to
// arrive still starts its session: the session is made as soon as the request's
// key has been checked, and is in use while the rest of the body arrives.
func TestSlowFirstBodyKeepsTheSessionAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		s := b.open(t)
		body := ackParams{limit: DefaultWindow}.frame().AppendTo(nil)
		req := httptest.NewRequest(http.MethodPost, s.path, &slowReader{b: body, delay: sessionIDLifetime + 3*time.Second})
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

// The broker keeps no state for a session until its first request: SYNs that
// are never followed leave no session and hold no slot, and a node that does
// follow up gets in at once.
func TestSYNsNeverFollowedLeaveNoState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		for range 10000 {
			if rec := b.syn(t, bubbleSession{}); rec.Code != http.StatusOK {
				t.Fatalf("a SYN answered %d", rec.Code)
			}
		}
		if b.srv.Sessions() != 0 || b.held.Load() != 0 {
			t.Fatalf("after 10000 SYNs never followed: %d sessions, %d slots", b.srv.Sessions(), b.held.Load())
		}
		s := b.open(t)
		if rec := b.post(t, s, ackParams{limit: DefaultWindow}.frame()); rec.Code != http.StatusOK {
			t.Fatalf("a real node's first request answered %d", rec.Code)
		}
		<-b.conns
		if b.srv.Sessions() != 1 || b.held.Load() != 1 {
			t.Fatalf("after a real first request: %d sessions, %d slots; want 1 and 1", b.srv.Sessions(), b.held.Load())
		}
	})
}

// A first request that cannot start a session gets the same answer as one for
// a session that does not exist, whatever the reason: an expired ID, an ID the
// broker never issued, the wrong key, an ID whose expiry was changed, or an ID
// whose session has already been and gone. None of them takes a slot.
func TestFirstRequestsThatCannotStartASessionAnswerAlike(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		first := ackParams{limit: DefaultWindow}.frame()
		baseline := b.post(t, bubbleSession{path: wscarrier.DefaultPath + "/" + strings.Repeat("ab", sessionIDLen), key: strings.Repeat("cd", sessionKeyLen)}, first)
		if baseline.Code != http.StatusNotFound {
			t.Fatalf("an unknown session answered %d", baseline.Code)
		}
		check := func(why string, s bubbleSession) {
			t.Helper()
			held, sessions := b.held.Load(), b.srv.Sessions()
			rec := b.post(t, s, first)
			if rec.Code != baseline.Code || !bytes.Equal(rec.Body.Bytes(), baseline.Body.Bytes()) {
				t.Errorf("%s: answered %d %q, want the unknown-session answer", why, rec.Code, rec.Body.Bytes())
			}
			if b.held.Load() != held || b.srv.Sessions() != sessions {
				t.Errorf("%s: took a slot or made a session", why)
			}
		}
		idOf := func(s bubbleSession) []byte { return mustHex(s.path[len(wscarrier.DefaultPath)+1:]) }
		withID := func(s bubbleSession, id []byte) bubbleSession {
			s.path = wscarrier.DefaultPath + "/" + hex.EncodeToString(id)
			return s
		}

		s := b.open(t)
		wrong := []byte(s.key)
		wrong[0] ^= 1
		check("the wrong key", bubbleSession{path: s.path, key: string(wrong)})

		forged := newSessionID(time.Now().Add(time.Minute))
		check("an ID the broker never issued", bubbleSession{path: withID(s, forged[:]).path, key: s.key})

		altered := idOf(s)
		binary.BigEndian.PutUint64(altered[16:], uint64(time.Now().Add(time.Hour).Unix()))
		check("an ID with its expiry changed", withID(s, altered))

		// Gone: the session is made, both ends close, and its ID is presented
		// again.
		gone := b.open(t)
		b.post(t, gone, first, &frame.Frame{Type: frame.FIN})
		conn := <-b.conns
		_ = conn.Close()
		synctest.Wait()
		if b.srv.Sessions() != 0 {
			t.Fatal("the closed session lingered")
		}
		check("an ID whose session has been and gone", gone)

		expired := b.open(t)
		time.Sleep(sessionIDLifetime + 2*time.Second)
		check("an expired ID", expired)
	})
}

// A broker that restarts no longer recognises the session IDs it handed out.
func TestARestartedBrokerDoesNotKnowEarlierIDs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		before, after := newBubbleServer(), newBubbleServer()
		defer close(before.done)
		defer close(after.done)
		s := before.open(t)
		if rec := after.post(t, s, ackParams{limit: DefaultWindow}.frame()); rec.Code != http.StatusNotFound {
			t.Fatalf("an ID from before the restart answered %d, want 404", rec.Code)
		}
		if after.held.Load() != 0 || after.srv.Sessions() != 0 {
			t.Fatal("an ID from before the restart made a session")
		}
	})
}

// A first request that finds no slot free is told to retry, with nothing made,
// and the same request succeeds once a slot frees up.
func TestFirstRequestWaitsForASlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		s := b.open(t)
		b.refuse.Store(true)
		rec := b.post(t, s, ackParams{limit: DefaultWindow}.frame())
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("a first request with no slot free answered %d (Retry-After %q), want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
		}
		if b.srv.Sessions() != 0 || b.held.Load() != 0 {
			t.Fatal("a refused first request made a session")
		}
		b.refuse.Store(false)
		if rec := b.post(t, s, ackParams{limit: DefaultWindow}.frame()); rec.Code != http.StatusOK {
			t.Fatalf("the retried first request answered %d", rec.Code)
		}
		<-b.conns
	})
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Session IDs must be lowercase hex, exactly as the broker issued them. The
// same bytes spelled in upper case are not the ID: they start no session, and
// reach no live one.
func TestSessionIDsMustBeLowercaseHex(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		first := ackParams{limit: DefaultWindow}.frame()
		unknown := b.post(t, bubbleSession{path: wscarrier.DefaultPath + "/" + strings.Repeat("ab", sessionIDLen), key: strings.Repeat("cd", sessionKeyLen)}, first)
		upper := func(s bubbleSession) bubbleSession {
			s.path = wscarrier.DefaultPath + "/" + strings.ToUpper(s.path[len(wscarrier.DefaultPath)+1:])
			return s
		}

		fresh := b.open(t)
		live := b.open(t)
		if rec := b.post(t, live, first); rec.Code != http.StatusOK {
			t.Fatalf("a first request answered %d", rec.Code)
		}
		<-b.conns
		for name, s := range map[string]bubbleSession{"a new ID": upper(fresh), "a live session's ID": upper(live)} {
			rec := b.post(t, s, first)
			if rec.Code != unknown.Code || !bytes.Equal(rec.Body.Bytes(), unknown.Body.Bytes()) {
				t.Errorf("%s in upper case answered %d %q, want the unknown-session answer", name, rec.Code, rec.Body.Bytes())
			}
		}
		synctest.Wait()
		if b.srv.Sessions() != 1 || b.held.Load() != 1 {
			t.Fatalf("after upper-case spellings: %d sessions, %d slots; want 1 and 1", b.srv.Sessions(), b.held.Load())
		}
		// The lowercase IDs still work.
		if rec := b.post(t, fresh, first); rec.Code != http.StatusOK {
			t.Fatalf("the lowercase ID afterwards answered %d", rec.Code)
		}
		<-b.conns
	})
}

// The broker remembers used session IDs up to a limit. At the limit a new
// session waits (503, Retry-After) until IDs expire; none is forgotten early,
// so a used ID is still refused.
func TestUsedIDsHaveALimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		defer close(b.done)
		b.srv.mu.Lock()
		b.srv.used.max = 3
		b.srv.mu.Unlock()
		first := ackParams{limit: DefaultWindow}.frame()
		bye := &frame.Frame{Type: frame.Error, Payload: []byte("done")}
		var gone []bubbleSession
		for range 3 {
			s := b.open(t)
			if rec := b.post(t, s, first, bye); rec.Code != http.StatusOK {
				t.Fatalf("a short session answered %d", rec.Code)
			}
			gone = append(gone, s)
		}
		synctest.Wait()
		if b.srv.Sessions() != 0 || b.held.Load() != 0 {
			t.Fatalf("%d sessions, %d slots after three short sessions", b.srv.Sessions(), b.held.Load())
		}
		waiting := b.open(t)
		rec := b.post(t, waiting, first)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("a first request with the used-ID set full answered %d (Retry-After %q), want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
		}
		if b.held.Load() != 0 || b.srv.Sessions() != 0 {
			t.Fatal("a first request at the limit took a slot or made a session")
		}
		if rec := b.post(t, gone[0], first); rec.Code != http.StatusNotFound {
			t.Fatalf("a used ID at the limit answered %d, want 404", rec.Code)
		}

		time.Sleep(sessionIDLifetime + 2*time.Second)
		synctest.Wait()
		b.srv.mu.Lock()
		n := b.srv.used.len()
		b.srv.mu.Unlock()
		if n != 0 {
			t.Fatalf("%d used IDs remembered after they all expired", n)
		}
		s := b.open(t)
		if rec := b.post(t, s, first); rec.Code != http.StatusOK {
			t.Fatalf("a first request once used IDs expired answered %d", rec.Code)
		}
		<-b.conns
	})
}

// Pruning visits only the IDs that have expired, however many are held.
func TestPruningVisitsOnlyExpiredIDs(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	u := newUsedIDs(1_000_000, t0)
	for i := range 100_000 {
		u.add(fmt.Sprintf("later-%d", i), t0.Add(time.Hour))
	}
	for i := range 10 {
		u.add(fmt.Sprintf("soon-%d", i), t0.Add(time.Second))
	}
	if visited := u.prune(t0.Add(5 * time.Second)); visited != 10 {
		t.Fatalf("pruning visited %d IDs, want only the 10 that expired", visited)
	}
	if u.len() != 100_000 || u.has("soon-3") || !u.has("later-3") {
		t.Fatalf("after pruning: %d IDs, soon-3 %v, later-3 %v", u.len(), u.has("soon-3"), u.has("later-3"))
	}
	if visited := u.prune(t0.Add(10 * time.Second)); visited != 0 {
		t.Fatalf("a prune with nothing expired visited %d IDs", visited)
	}
}

// The used-ID set is sized from the HTTPS carrier's own session limit, not
// the listener's: a broker with room for 32768 WebSocket pipes does not keep
// two million IDs for the HTTPS sessions it never has.
func TestUsedIDLimitScalesWithTheHTTPSSessionLimit(t *testing.T) {
	for _, tc := range []struct{ maxSessions, want int }{{DefaultMaxSessions, 100_000}, {10_000, 640_000}} {
		if got := usedIDLimit(tc.maxSessions); got != tc.want {
			t.Errorf("usedIDLimit(%d) = %d, want %d", tc.maxSessions, got, tc.want)
		}
	}
	s := Handler(ServerConfig{Admission: wscarrier.Admission{MaxSessions: wscarrier.DefaultMaxSessions, Done: make(chan struct{})}})
	if s.used.max != 100_000 {
		t.Fatalf("a handler on a listener of %d sessions keeps %d IDs, want 100000 from its own %d", wscarrier.DefaultMaxSessions, s.used.max, DefaultMaxSessions)
	}
}

// Concurrent first requests for one ID make one session and take one slot; a
// first request refused a slot leaves nothing behind, and the same ID works
// once a slot is free.
func TestConcurrentFirstRequestsMakeOneSession(t *testing.T) {
	b := newBubbleServer()
	defer close(b.done)
	go func() {
		for range b.conns {
		}
	}()
	first := ackParams{limit: DefaultWindow}.frame()
	for range 200 {
		s := b.open(t)
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() { defer wg.Done(); b.post(t, s, first) }()
		}
		wg.Wait()
	}
	if b.srv.Sessions() != 200 || b.held.Load() != 200 {
		t.Fatalf("200 IDs, 8 concurrent first requests each: %d sessions, %d slots", b.srv.Sessions(), b.held.Load())
	}
	b.refuse.Store(true)
	s := b.open(t)
	if rec := b.post(t, s, first); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a first request with no slot free answered %d", rec.Code)
	}
	b.srv.mu.Lock()
	used := b.srv.used.has(s.path[len(wscarrier.DefaultPath)+1:])
	b.srv.mu.Unlock()
	if used || b.held.Load() != 200 {
		t.Fatalf("a first request refused a slot left used=%v, %d slots", used, b.held.Load())
	}
	b.refuse.Store(false)
	if rec := b.post(t, s, first); rec.Code != http.StatusOK {
		t.Fatalf("the same ID once a slot is free answered %d", rec.Code)
	}
}

// A first request after the listener closed leaves no session or slot behind.
func TestFirstRequestAfterTheListenerClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		s := b.open(t)
		close(b.done)
		synctest.Wait()
		b.post(t, s, ackParams{limit: DefaultWindow}.frame())
		synctest.Wait()
		if b.srv.Sessions() != 0 || b.held.Load() != 0 {
			t.Fatalf("a first request after the listener closed left %d sessions, %d slots", b.srv.Sessions(), b.held.Load())
		}
	})
}

// Without a token a session holds a place among those not yet authorized from
// its first request until its peer is authorized, it closes (its probation
// ran out, say), or the listener closes -- exactly once -- and a first request
// that finds no place free waits (503, Retry-After) without a slot.
func TestSessionsNotYetAuthorizedAreCountedExactly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleServer()
		first := ackParams{limit: DefaultWindow}.frame()
		start := func() *pipe {
			t.Helper()
			s := b.open(t)
			if rec := b.post(t, s, first); rec.Code != http.StatusOK {
				t.Fatalf("a first request answered %d", rec.Code)
			}
			return (<-b.conns).(*pipe)
		}
		check := func(why string, want int64) {
			t.Helper()
			synctest.Wait()
			if got := b.unauth.Load(); got != want {
				t.Fatalf("%s: %d places held, want %d", why, got, want)
			}
		}

		p := start()
		check("a session not yet authorized", 1)
		p.Authorize()
		p.Authorize()
		check("authorized (twice)", 0)

		p = start()
		_ = p.Close()
		check("closed before it was authorized", 0)
		p.Authorize()
		check("authorized after it closed", 0)

		b.full.Store(true)
		slots := b.held.Load()
		s := b.open(t)
		rec := b.post(t, s, first)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("a first request with no place free answered %d (Retry-After %q), want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
		}
		if b.held.Load() != slots {
			t.Fatalf("a refused first request took a slot: %d, was %d", b.held.Load(), slots)
		}
		b.full.Store(false)

		start()
		start()
		check("two more", 2)
		close(b.done)
		check("the listener closed", 0)
	})
}
