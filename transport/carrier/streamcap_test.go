package carrier

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// refusedStream opens a stream over d and reports whether the broker closed
// it without handing it on: its read ends within the wait.
func refusedStream(t *testing.T, d *MuxDialer) (net.Conn, bool) {
	t.Helper()
	st, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = st.Read(make([]byte, 1))
	return st, errors.Is(err, io.EOF)
}

// A pipe not yet authorized holds at most its cap of streams: one more is
// closed as it is accepted, not queued; closing one makes room; and the cap
// lifts when the pipe is authorized.
func TestUnauthorizedStreamCap(t *testing.T) {
	b := newFirstBytesBroker(t, false, false, WithUnauthorizedStreams(2))
	d, _ := b.dial(t)
	b.timers.await(t)
	_, s1 := b.stream(t, d)
	b.stream(t, d)
	if _, refused := refusedStream(t, d); !refused {
		t.Fatal("a third stream on a pipe capped at 2 was not closed")
	}
	state := s1.(*pipeConn).state
	_ = s1.Close()
	if n := state.open.Load(); n != 1 {
		t.Fatalf("%d streams open after one of two closed", n)
	}
	_, s3 := b.stream(t, d)
	if _, refused := refusedStream(t, d); !refused {
		t.Fatal("a stream past the cap was not closed after another took the freed place")
	}
	AuthorizePipe(s3)
	for range 5 {
		b.stream(t, d)
	}
	if n := b.flooded.Load(); n != 0 {
		t.Fatalf("Flooded ran %d times for refusals its peer closed", n)
	}
}

// A peer that keeps refused streams open, or sends on one after it is closed,
// has its pipe closed and reported; a peer that closes them as a CEDAR
// client does is left alone however many it opens.
func TestUnauthorizedStreamFlood(t *testing.T) {
	t.Run("closes what is refused", func(t *testing.T) {
		b := newFirstBytesBroker(t, false, false, WithUnauthorizedStreams(1))
		d, pipe := b.dial(t)
		b.timers.await(t)
		b.stream(t, d)
		for i := range 3 * floodLingering {
			st, refused := refusedStream(t, d)
			if !refused {
				t.Fatalf("stream %d past the cap was not refused", i)
			}
			_ = st.Close()
		}
		if n := b.flooded.Load(); n != 0 || pipe.(*trackedPipe).closed.Load() {
			t.Fatalf("a peer that closed its refused streams was treated as flooding (Flooded %d)", n)
		}
	})
	t.Run("keeps them open", func(t *testing.T) {
		b := newFirstBytesBroker(t, false, false, WithUnauthorizedStreams(1))
		d, pipe := b.dial(t)
		b.timers.await(t)
		b.stream(t, d)
		for range floodLingering + 1 {
			st, err := d.Open(t.Context())
			if err != nil {
				break // the pipe is already gone
			}
			t.Cleanup(func() { _ = st.Close() })
		}
		waitFor(t, "the flooding pipe to close", pipe.(*trackedPipe).closed.Load)
		if n := b.flooded.Load(); n != 1 {
			t.Fatalf("Flooded ran %d times, want 1", n)
		}
		if b.last.Load() != pipe {
			t.Fatal("Flooded was not handed the pipe")
		}
	})
	t.Run("sends on a refused stream", func(t *testing.T) {
		b := newFirstBytesBroker(t, false, false, WithUnauthorizedStreams(1))
		d, pipe := b.dial(t)
		b.timers.await(t)
		b.stream(t, d)
		st, err := d.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = st.Write(make([]byte, 4*floodDrain)) }()
		waitFor(t, "the flooding pipe to close", pipe.(*trackedPipe).closed.Load)
		if n := b.flooded.Load(); n != 1 {
			t.Fatalf("Flooded ran %d times, want 1", n)
		}
	})
}

// The cap applies only to a pipe whose peer must still be authorized, and
// only such a pipe gets the short accept backlog.
func TestStreamCapScope(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pre, bare bool
	}{{"authorized on arrival", true, false}, {"transport without authorization", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFirstBytesBroker(t, tc.pre, tc.bare, WithUnauthorizedStreams(1))
			d, _ := b.dial(t)
			for range 4 {
				b.stream(t, d)
			}
		})
	}
	l := &MuxListener{unauthStreams: 4}
	a, c := net.Pipe()
	defer a.Close()
	defer c.Close()
	if got := l.serverConfig(&trackedPipe{Conn: a}).AcceptBacklog; got != unauthorizedBacklog {
		t.Errorf("a pipe not yet authorized gets a backlog of %d, want %d", got, unauthorizedBacklog)
	}
	if got := l.serverConfig(&trackedPipe{Conn: a, pre: true}).AcceptBacklog; got != yamuxConfig(0).AcceptBacklog {
		t.Errorf("an authorized pipe gets a backlog of %d, want yamux's", got)
	}
	l.unauthStreams = 0
	if got := l.serverConfig(&trackedPipe{Conn: a}).AcceptBacklog; got != yamuxConfig(0).AcceptBacklog {
		t.Errorf("with no cap, a backlog of %d, want yamux's", got)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
