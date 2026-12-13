package carrier

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTimers stands in for time.AfterFunc: the test fires the timers itself.
type fakeTimers struct {
	mu      sync.Mutex
	timers  []*fakeTimer
	started chan struct{} // receives once per timer started
}

type fakeTimer struct {
	d       time.Duration
	f       func()
	stopped atomic.Bool
}

func newFakeTimers() *fakeTimers { return &fakeTimers{started: make(chan struct{}, 16)} }

func (ft *fakeTimers) afterFunc(d time.Duration, f func()) func() bool {
	t := &fakeTimer{d: d, f: f}
	ft.mu.Lock()
	ft.timers = append(ft.timers, t)
	ft.mu.Unlock()
	ft.started <- struct{}{}
	return func() bool { return !t.stopped.Swap(true) }
}

// await waits for the next timer to start.
func (ft *fakeTimers) await(t *testing.T) {
	t.Helper()
	select {
	case <-ft.started:
	case <-time.After(10 * time.Second):
		t.Fatal("no first-bytes timer was started")
	}
}

// fire runs every timer not stopped, as if its time had come, and reports
// how many there were.
func (ft *fakeTimers) fire() int {
	ft.mu.Lock()
	ts := append([]*fakeTimer(nil), ft.timers...)
	ft.mu.Unlock()
	n := 0
	for _, t := range ts {
		if !t.stopped.Swap(true) {
			n++
			t.f()
		}
	}
	return n
}

// trackedPipe is a pipe whose peer must be authorized unless pre, and which
// records being closed.
type trackedPipe struct {
	net.Conn
	pre    bool
	closed atomic.Bool
}

func (p *trackedPipe) Authorized() bool { return p.pre }
func (p *trackedPipe) Authorize()       {}
func (p *trackedPipe) Close() error {
	p.closed.Store(true)
	return p.Conn.Close()
}

// trackedListener wraps each accepted connection in a trackedPipe (or leaves
// it bare, for a transport without authorization) and hands it to the test.
type trackedListener struct {
	net.Listener
	pre   bool
	bare  bool
	pipes chan net.Conn
}

func (l trackedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if !l.bare {
		c = &trackedPipe{Conn: c, pre: l.pre}
	}
	l.pipes <- c
	return c, nil
}

// firstBytesBroker is a MuxListener with the first-bytes deadline on fake
// timers, and what its Silent hook was told.
type firstBytesBroker struct {
	ml      *MuxListener
	addr    string
	timers  *fakeTimers
	pipes   chan net.Conn
	silent  atomic.Int32
	overrun atomic.Int32
	expired atomic.Int32
	refused atomic.Int32 // streams refused over the cap
	last    atomic.Value // net.Conn: the last pipe Silent or Overrun was told of
}

func newFirstBytesBroker(t *testing.T, pre, bare bool, opts ...MuxOption) *firstBytesBroker {
	t.Helper()
	inner := tcpListener(t)
	b := &firstBytesBroker{addr: inner.Addr().String(), timers: newFakeTimers(), pipes: make(chan net.Conn, 4)}
	base := []MuxOption{
		WithFirstStreamTimeout(time.Hour),
		WithFirstBytesTimeout(15 * time.Second),
		WithPipeHooks(PipeHooks{
			Silent:  func(p net.Conn) { b.silent.Add(1); b.last.Store(p) },
			Overrun: func(p net.Conn) { b.overrun.Add(1); b.last.Store(p) },
			Expired: func(net.Conn) { b.expired.Add(1) },
		}),
		func(l *MuxListener) {
			l.afterFunc = b.timers.afterFunc
			l.refused = func() { b.refused.Add(1) }
		},
	}
	b.ml = NewMuxListener(trackedListener{Listener: inner, pre: pre, bare: bare, pipes: b.pipes}, append(base, opts...)...)
	t.Cleanup(func() { _ = b.ml.Close() })
	return b
}

// dial opens a pipe and returns its dialer and the broker's pipe.
func (b *firstBytesBroker) dial(t *testing.T) (*MuxDialer, net.Conn) {
	t.Helper()
	c, err := net.Dial("tcp", b.addr)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewMuxDialer(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d, <-b.pipes
}

// stream opens a stream over d and returns both ends.
func (b *firstBytesBroker) stream(t *testing.T, d *MuxDialer) (client, srv net.Conn) {
	t.Helper()
	client, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	srv, err = b.ml.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return client, srv
}

// A pipe whose peer must be authorized, and that gets no byte of a command to
// the broker, is closed at the first-bytes deadline -- whether it opened no
// stream or a stream it sent nothing on -- and the Silent hook is told which
// pipe it was.
func TestFirstBytesDeadlineClosesSilentPipe(t *testing.T) {
	t.Run("no stream", func(t *testing.T) {
		b := newFirstBytesBroker(t, false, false)
		_, pipe := b.dial(t)
		b.timers.await(t)
		if n := b.timers.fire(); n != 1 {
			t.Fatalf("%d first-bytes timers were running, want 1", n)
		}
		if !pipe.(*trackedPipe).closed.Load() {
			t.Fatal("a pipe that opened no stream was not closed at the first-bytes deadline")
		}
		if n := b.silent.Load(); n != 1 {
			t.Fatalf("Silent ran %d times, want 1", n)
		}
		if b.last.Load() != pipe {
			t.Fatalf("Silent was handed %v, not the accepted pipe", b.last.Load())
		}
		if n := b.expired.Load(); n != 1 {
			t.Fatalf("Expired ran %d times, want 1: the broker's deadline closed the pipe", n)
		}
	})
	t.Run("stream sends nothing", func(t *testing.T) {
		b := newFirstBytesBroker(t, false, false)
		d, pipe := b.dial(t)
		b.timers.await(t)
		_, srv := b.stream(t, d)
		// The broker reads, as cedar does, and nothing arrives.
		read := make(chan error, 1)
		go func() { _, err := srv.Read(make([]byte, 1)); read <- err }()
		b.timers.fire()
		if !pipe.(*trackedPipe).closed.Load() {
			t.Fatal("a pipe whose stream sent nothing was not closed at the first-bytes deadline")
		}
		if err := <-read; err == nil {
			t.Fatal("the stream's read succeeded after its pipe was closed")
		}
		if n := b.silent.Load(); n != 1 {
			t.Fatalf("Silent ran %d times, want 1", n)
		}
	})
}

// The deadline ends once the broker reads a byte over the pipe, when the
// broker closes a stream it never read (it refused it), or when the pipe is
// authorized; and it does not apply to a pipe authorized on arrival or to a
// transport without authorization.
func TestFirstBytesDeadlineSparesPipes(t *testing.T) {
	cases := []struct {
		name string
		pre  bool
		act  func(t *testing.T, srv, client net.Conn)
	}{
		{"bytes read", false, func(t *testing.T, srv, client net.Conn) {
			go func() { _, _ = client.Write([]byte{0, 0, 0, 1}) }()
			if _, err := io.ReadFull(srv, make([]byte, 4)); err != nil {
				t.Fatal(err)
			}
		}},
		{"stream refused unread", false, func(t *testing.T, srv, _ net.Conn) {
			_ = srv.Close()
		}},
		{"authorized", false, func(t *testing.T, srv, _ net.Conn) {
			AuthorizePipe(srv)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newFirstBytesBroker(t, tc.pre, false)
			d, pipe := b.dial(t)
			b.timers.await(t)
			client, srv := b.stream(t, d)
			tc.act(t, srv, client)
			b.timers.fire()
			if pipe.(*trackedPipe).closed.Load() {
				t.Fatal("the pipe was closed by the first-bytes deadline")
			}
			if n := b.silent.Load(); n != 0 {
				t.Fatalf("Silent ran %d times, want none", n)
			}
		})
	}
	t.Run("a read that returns nothing does not end it", func(t *testing.T) {
		b := newFirstBytesBroker(t, false, false)
		d, pipe := b.dial(t)
		b.timers.await(t)
		client, srv := b.stream(t, d)
		// The peer closes its stream without a byte; the broker reads EOF
		// and closes its end. That is the peer's silence, not a refusal.
		_ = client.Close()
		if _, err := srv.Read(make([]byte, 1)); err == nil {
			t.Fatal("read a byte from a stream the peer closed empty")
		}
		_ = srv.Close()
		b.timers.fire()
		if !pipe.(*trackedPipe).closed.Load() {
			t.Fatal("a pipe whose only stream closed empty was spared the first-bytes deadline")
		}
	})
	for _, tc := range []struct {
		name      string
		pre, bare bool
	}{{"authorized on arrival", true, false}, {"transport without authorization", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFirstBytesBroker(t, tc.pre, tc.bare)
			d, _ := b.dial(t)
			b.stream(t, d)
			if n := b.timers.fire(); n != 0 {
				t.Fatalf("%d first-bytes timers were started, want none", n)
			}
		})
	}
}

// PipeOf returns the accepted pipe for a stream from a MuxListener, and
// nothing for any other connection.
func TestPipeOf(t *testing.T) {
	b := newFirstBytesBroker(t, true, false)
	d, pipe := b.dial(t)
	_, srv := b.stream(t, d)
	p, ok := PipeOf(srv)
	if !ok {
		t.Fatal("PipeOf did not recognise a stream from a MuxListener")
	}
	if p != pipe {
		t.Fatalf("PipeOf returned %v, not the accepted pipe", p)
	}
	a, c := net.Pipe()
	defer a.Close()
	defer c.Close()
	if _, ok := PipeOf(a); ok {
		t.Fatal("PipeOf recognised a connection that is not a carrier stream")
	}
}
