package carrier

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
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
	if n := b.overrun.Load(); n != 0 {
		t.Fatalf("Overrun ran %d times for refusals its peer closed", n)
	}
}

// A peer that sends well past a CEDAR command on a stream the broker refused
// has its pipe closed and reported; one that closes its refused streams as a
// CEDAR client does is left alone however many it opens.
func TestRefusedStreamOverrun(t *testing.T) {
	t.Run("closes what is refused", func(t *testing.T) {
		b := newFirstBytesBroker(t, false, false, WithUnauthorizedStreams(1))
		d, pipe := b.dial(t)
		b.timers.await(t)
		b.stream(t, d)
		for i := range 64 {
			st, refused := refusedStream(t, d)
			if !refused {
				t.Fatalf("stream %d past the cap was not refused", i)
			}
			_ = st.Close()
		}
		if n := b.overrun.Load(); n != 0 || pipe.(*trackedPipe).closed.Load() {
			t.Fatalf("a peer that closed its refused streams was reported (Overrun %d)", n)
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
		go func() { _, _ = st.Write(make([]byte, 4*overrunBytes)) }()
		waitFor(t, "the pipe to close", pipe.(*trackedPipe).closed.Load)
		if n := b.overrun.Load(); n != 1 {
			t.Fatalf("Overrun ran %d times, want 1", n)
		}
		if b.last.Load() != pipe {
			t.Fatal("Overrun was not handed the pipe")
		}
	})
}

// A burst of streams opened at once -- outbound connections queued while a
// pipe was down, released when the new one comes up -- each behaving as a
// CEDAR client does (send its command, read, close when the broker closes
// it), is not reported and does not close the pipe, however long the
// refused streams take to be closed: on a real path every client reads its
// refusal a round trip after the whole burst was sent. The burst is larger
// than maxRefusedDraining, so part of it waits in yamux's backlog until the
// first refused streams are closed, but no larger than that backlog can hold.
func TestBurstOfWellBehavedStreams(t *testing.T) {
	const capN, burst = DefaultUnauthorizedStreams, DefaultUnauthorizedStreams + maxRefusedDraining + 200
	b := newFirstBytesBroker(t, false, false, WithUnauthorizedStreams(capN))
	d, pipe := b.dial(t)
	b.timers.await(t)

	accepted := make(chan net.Conn, burst)
	go func() {
		for {
			c, err := b.ml.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	release := make(chan struct{})
	var eofs atomic.Int32
	var wg sync.WaitGroup
	for range burst {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := d.Open(t.Context())
			if err != nil {
				return
			}
			defer st.Close()
			_, _ = st.Write([]byte("a CEDAR command header"))
			<-release // the round trip before the refusal is seen
			_ = st.SetReadDeadline(time.Now().Add(30 * time.Second))
			if _, err := io.Copy(io.Discard, st); err == nil {
				eofs.Add(1)
			}
		}()
	}
	var held []net.Conn
	for range capN {
		held = append(held, <-accepted)
	}
	waitFor(t, "the first refused streams", func() bool { return int(b.refused.Load()) == maxRefusedDraining })
	close(release)
	waitFor(t, "the refused streams' peers to close them", func() bool { return eofs.Load() == burst-capN })
	for _, c := range held {
		_ = c.Close()
	}
	wg.Wait()
	if n := b.refused.Load(); int(n) != burst-capN {
		t.Fatalf("%d of the burst refused, want %d", n, burst-capN)
	}
	if n := b.overrun.Load(); n != 0 || pipe.(*trackedPipe).closed.Load() {
		t.Fatalf("a burst of %d well-behaved streams was reported (Overrun %d) or closed the pipe (%v)",
			burst, n, pipe.(*trackedPipe).closed.Load())
	}
}

// While too many refused streams are still being drained, the pipe takes no
// more streams -- they wait in yamux's backlog -- rather than refusing them,
// and it is not closed. Once it is authorized it takes them all.
func TestRefusedStreamsPauseRatherThanClose(t *testing.T) {
	const maxDraining = 8
	b := newFirstBytesBroker(t, false, false, WithUnauthorizedStreams(1),
		func(l *MuxListener) { l.maxDraining = maxDraining })
	d, pipe := b.dial(t)
	b.timers.await(t)
	_, srv := b.stream(t, d)
	for range maxDraining {
		st, err := d.Open(t.Context()) // refused, and held open
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
	}
	waitFor(t, "the refused streams", func() bool { return b.refused.Load() == maxDraining })
	const waiting = 20
	for range waiting {
		st, err := d.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
	}
	AuthorizePipe(srv)
	for i := range waiting {
		c := b.acceptWithin(t, 10*time.Second)
		if c == nil {
			t.Fatalf("stream %d of those waiting was not handed on (%d refused)", i, b.refused.Load())
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	if n := b.refused.Load(); n != maxDraining {
		t.Fatalf("%d streams refused, want only the first %d: the rest should have waited", n, maxDraining)
	}
	if pipe.(*trackedPipe).closed.Load() || b.overrun.Load() != 0 {
		t.Fatal("refused streams held open closed the pipe")
	}
}

// Data on a stream refused before the pipe was authorized does not close the
// pipe once it is.
func TestNoOverrunOnceAuthorized(t *testing.T) {
	b := newFirstBytesBroker(t, false, false, WithUnauthorizedStreams(1))
	d, pipe := b.dial(t)
	b.timers.await(t)
	_, s := b.stream(t, d)
	refused, ok := refusedStream(t, d)
	if !ok {
		t.Fatal("the second stream was not refused")
	}
	AuthorizePipe(s)
	written := make(chan struct{})
	go func() {
		defer close(written)
		_, _ = refused.Write(make([]byte, 16*overrunBytes))
	}()
	// The write completes only once the broker has read most of it: it is
	// four times yamux's 256 KiB window.
	<-written
	_ = refused.Close()
	b.stream(t, d) // the pipe still carries new streams
	if pipe.(*trackedPipe).closed.Load() || b.overrun.Load() != 0 {
		t.Fatal("data on a stream refused before authorization closed the authorized pipe")
	}
}

// Once a pipe that started capped is authorized, it takes a burst as large
// as a pipe authorized on arrival does, every stream served.
func TestAuthorizedPipeTakesABurst(t *testing.T) {
	for _, pre := range []bool{false, true} {
		name := "authorized later"
		if pre {
			name = "authorized on arrival"
		}
		t.Run(name, func(t *testing.T) {
			b := newFirstBytesBroker(t, pre, false, WithUnauthorizedStreams(DefaultUnauthorizedStreams))
			d, _ := b.dial(t)
			if !pre {
				b.timers.await(t)
				_, s := b.stream(t, d)
				AuthorizePipe(s)
			}
			go func() {
				for {
					c, err := b.ml.Accept()
					if err != nil {
						return
					}
					go func() { _, _ = io.Copy(c, c) }() // echo
				}
			}()
			const burst = 500
			var failed atomic.Int32
			var wg sync.WaitGroup
			for range burst {
				wg.Add(1)
				go func() {
					defer wg.Done()
					st, err := d.Open(t.Context())
					if err != nil {
						failed.Add(1)
						return
					}
					defer st.Close()
					_ = st.SetDeadline(time.Now().Add(30 * time.Second))
					if _, err := st.Write([]byte("x")); err != nil {
						failed.Add(1)
						return
					}
					if _, err := io.ReadFull(st, make([]byte, 1)); err != nil {
						failed.Add(1)
					}
				}()
			}
			wg.Wait()
			if n := failed.Load(); n != 0 {
				t.Fatalf("%d of %d streams on an authorized pipe failed", n, burst)
			}
		})
	}
}

// The cap applies only to a pipe whose peer must still be authorized.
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

// Once a pipe is authorized its streams are handed on one at a time, in the
// order they were opened, as on a pipe that was never capped.
func TestAuthorizedPipeHandsOnInOrder(t *testing.T) {
	b := newFirstBytesBroker(t, false, false, WithUnauthorizedStreams(DefaultUnauthorizedStreams))
	d, _ := b.dial(t)
	b.timers.await(t)
	_, s := b.stream(t, d)
	AuthorizePipe(s)
	const n = 200
	for i := range n {
		st, err := d.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if _, err := st.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range n {
		c, err := b.ml.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		var one [1]byte
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(c, one[:]); err != nil {
			t.Fatal(err)
		}
		if int(one[0]) != i%256 {
			t.Fatalf("stream %d handed on as number %d: out of order", one[0], i)
		}
	}
}

// acceptWithin returns the next stream the listener hands on, or nil if none
// comes within limit: a bound on a test that fails, not a wait it relies on.
func (b *firstBytesBroker) acceptWithin(t *testing.T, limit time.Duration) net.Conn {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() {
		if c, err := b.ml.Accept(); err == nil {
			ch <- c
		}
	}()
	select {
	case c := <-ch:
		return c
	case <-time.After(limit):
		return nil
	}
}
