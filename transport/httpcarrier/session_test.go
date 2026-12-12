package httpcarrier

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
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

func newBubbleServer() *bubbleServer {
	b := &bubbleServer{conns: make(chan net.Conn, 4), done: make(chan struct{})}
	b.srv = Handler(ServerConfig{Admission: wscarrier.Admission{
		Path:    wscarrier.DefaultPath,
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

func (b *bubbleServer) post(t *testing.T, path string, frames ...*frame.Frame) *httptest.ResponseRecorder {
	t.Helper()
	var body []byte
	for _, f := range frames {
		body = f.AppendTo(body)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	b.srv.ServeHTTP(rec, req)
	return rec
}

func (b *bubbleServer) open(t *testing.T) string {
	t.Helper()
	rec := b.post(t, wscarrier.DefaultPath, &frame.Frame{Type: frame.SYN, Payload: synParams{version: protocolVersion, window: DefaultWindow}.encode()})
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
	return wscarrier.DefaultPath + "/" + syn.sessionID()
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
		path := b.open(t)
		const hold = 5 * time.Second
		start := time.Now()
		b.post(t, path, pollFrame(hold)) // held for the whole hold: nothing to send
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
		if rec := b.post(t, path, pollFrame(hold)); rec.Code != http.StatusNotFound {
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
		path := b.open(t)
		const hold = 20 * time.Second
		ended := make(chan time.Duration, 1)
		start := time.Now()
		go func() {
			b.post(t, path, pollFrame(hold))
			ended <- time.Since(start)
		}()
		synctest.Wait() // the first poll is held

		second := make(chan struct{})
		go func() {
			b.post(t, path, pollFrame(hold))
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
		path := b.open(t)
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- b.post(t, path, pollFrame(10*time.Second)) }()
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
