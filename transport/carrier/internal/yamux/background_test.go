package yamux

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	upstream "github.com/hashicorp/yamux"
)

// path is one direction of a connection: what is written waits in a buffer,
// leaves it at a rate, and arrives some time later. A frame arrives whole: a
// session holds a stream's lock while it waits for the rest of one, and time
// in a bubble does not pass while something waits for a lock.
type path struct {
	rate   float64 // bytes a second
	delay  time.Duration
	buffer int

	mu     sync.Mutex
	change *sync.Cond
	queued int
	free   time.Time // when the last byte queued will have left
	header []byte    // of a frame whose body is still to come
	in     []byte
	closed bool
}

func newPath(rate float64, delay time.Duration, buffer int) *path {
	p := &path{rate: rate, delay: delay, buffer: buffer}
	p.change = sync.NewCond(&p.mu)
	return p
}

func (p *path) Write(b []byte) (int, error) {
	if len(p.header) == 0 && len(b) == headerSize && header(b).MsgType() == typeData && header(b).Length() > 0 {
		p.header = bytes.Clone(b)
		return len(b), nil
	}
	frame := append(p.header, b...)
	p.header = nil
	if err := p.send(frame); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *path) send(b []byte) error {
	for sent := 0; sent < len(b); {
		p.mu.Lock()
		for !p.closed && p.queued >= p.buffer {
			p.change.Wait()
		}
		if p.closed {
			p.mu.Unlock()
			return net.ErrClosed
		}
		n := min(len(b)-sent, 1400)
		sent += n
		p.queued += n
		if now := time.Now(); p.free.Before(now) {
			p.free = now
		}
		p.free = p.free.Add(time.Duration(float64(n) / p.rate * float64(time.Second)))
		left := time.Until(p.free)
		time.AfterFunc(left, func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.queued -= n
			p.change.Broadcast()
		})
		if sent == len(b) {
			time.AfterFunc(left+p.delay, func() {
				p.mu.Lock()
				defer p.mu.Unlock()
				p.in = append(p.in, b...)
				p.change.Broadcast()
			})
		}
		p.mu.Unlock()
	}
	return nil
}

func (p *path) Read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.in) == 0 {
		if p.closed {
			return 0, io.EOF
		}
		p.change.Wait()
	}
	n := copy(b, p.in)
	p.in = p.in[n:]
	return n, nil
}

func (p *path) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.change.Broadcast()
	return nil
}

type pathEnd struct{ in, out *path }

func (e pathEnd) Read(b []byte) (int, error)  { return e.in.Read(b) }
func (e pathEnd) Write(b []byte) (int, error) { return e.out.Write(b) }
func (e pathEnd) Close() error                { _ = e.in.Close(); return e.out.Close() }

const megabit = 1e6 / 8

func quietConfig() *Config {
	c := DefaultConfig()
	c.LogOutput = io.Discard
	return c
}

// sessions is a session over a path of that rate, round trip and buffer.
func sessions(t *testing.T, rate float64, rtt time.Duration, buffer int) (client, server *Session) {
	t.Helper()
	a, b := newPath(rate, rtt/2, buffer), newPath(rate, rtt/2, buffer)
	client, err := Client(pathEnd{in: a, out: b}, quietConfig())
	if err != nil {
		t.Fatal(err)
	}
	server, err = Server(pathEnd{in: b, out: a}, quietConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = client.Close(), server.Close() })
	return client, server
}

// serve counts what arrives on the streams whose first byte is 'b', by stream,
// and echoes the others.
func serve(accept func() (net.Conn, error)) *sync.Map {
	var got sync.Map // stream's second byte -> *atomic.Int64
	go func() {
		for {
			c, err := accept()
			if err != nil {
				return
			}
			go func() {
				var kind [2]byte
				if _, err := io.ReadFull(c, kind[:]); err != nil {
					return
				}
				if kind[0] != 'b' {
					_, _ = io.Copy(c, c)
					_ = c.Close()
					return
				}
				n, _ := got.LoadOrStore(kind[1], new(atomic.Int64))
				buf := make([]byte, 64<<10)
				for {
					m, err := c.Read(buf)
					n.(*atomic.Int64).Add(int64(m))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return &got
}

func received(got *sync.Map) (total int64, each map[byte]int64) {
	each = map[byte]int64{}
	got.Range(func(id, n any) bool {
		each[id.(byte)] = n.(*atomic.Int64).Load()
		total += each[id.(byte)]
		return true
	})
	return total, each
}

// upload writes to a new background stream until the session ends.
func upload(t *testing.T, s *Session, id byte) *Stream {
	t.Helper()
	st, err := s.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	st.SetBackground()
	go func() {
		_, _ = st.Write([]byte{'b', id})
		for b := make([]byte, 32<<10); ; {
			if _, err := st.Write(b); err != nil {
				return
			}
		}
	}()
	return st
}

// roundTrip opens an ordinary stream and has 100 bytes echoed over it.
func roundTrip(t *testing.T, s *Session) time.Duration {
	t.Helper()
	start := time.Now()
	st, err := s.OpenStream()
	if err != nil {
		t.Fatalf("opening a stream: %v", err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.Write(append([]byte("e-"), make([]byte, 100)...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(st, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	return time.Since(start)
}

// Streams that upload all they can use the path, in equal parts, and what they
// add to the time of an ordinary stream's round trip is small, whatever the
// path's buffer would hold.
func TestBackgroundYields(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rate  float64
		rtt   time.Duration
		added time.Duration
		use   float64
	}{
		// The least there is to send, 32 KiB, is 130 ms at this rate.
		{"slow", 2 * megabit, 40 * time.Millisecond, 150 * time.Millisecond, 0.85},
		{"ordinary", 10 * megabit, 80 * time.Millisecond, 100 * time.Millisecond, 0.85},
		{"fast", 300 * megabit, 20 * time.Millisecond, 100 * time.Millisecond, 0.7},
		{"long", 100 * megabit, 250 * time.Millisecond, 100 * time.Millisecond, 0.7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const streams = 16
				client, server := sessions(t, tc.rate, tc.rtt, 4<<20)
				got := serve(server.Accept)
				for i := range streams {
					upload(t, client, byte(i))
				}
				time.Sleep(5 * time.Second)
				before, eachBefore := received(got)
				var worst time.Duration
				const during = 10 * time.Second
				for start := time.Now(); time.Since(start) < during; time.Sleep(200 * time.Millisecond) {
					worst = max(worst, roundTrip(t, client))
				}
				after, each := received(got)
				used := float64(after-before) / during.Seconds() / tc.rate
				t.Logf("%.0f%% of the path used; the slowest round trip took %s", 100*used, worst)
				// Opening the stream and writing to it are one round trip.
				if worst > tc.rtt+tc.added {
					t.Errorf("a round trip took %s", worst)
				}
				if used < tc.use {
					t.Errorf("%.0f%% of the path used, want %.0f%%", 100*used, 100*tc.use)
				}
				// Over the same time: which of them happened to be first to
				// the window when they started is no part of it.
				for id, n := range each {
					n -= eachBefore[id]
					if fair := (after - before) / streams; n < fair*8/10 || n > fair*12/10 {
						t.Errorf("a stream got %d bytes of %d, with %d streams", n, after-before, streams)
					}
				}
			})
		})
	}
}

// One background stream is not held to an ordinary stream's window.
func TestBackgroundWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := sessions(t, 1000*megabit, 20*time.Millisecond, 4<<20)
		got := serve(func() (net.Conn, error) {
			st, err := server.AcceptStream()
			if err != nil {
				return nil, err
			}
			st.SetBackground()
			return st, nil
		})
		upload(t, client, 0)
		time.Sleep(2 * time.Second)
		before, _ := received(got)
		time.Sleep(5 * time.Second)
		after, _ := received(got)
		if rate := float64(after-before) / 5; rate < 30e6 {
			t.Errorf("%.1f MB/s over 20 ms", rate/1e6)
		}
	})
}

// The streams of one session with the larger window are few enough for what
// they can hold, and their places are returned.
func TestBackgroundWindowBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := sessions(t, 1000*megabit, time.Millisecond, 4<<20)
		_ = serve(server.Accept)
		var sts []*Stream
		const most = backgroundWindows / backgroundWindow
		for i := range most + 8 {
			sts = append(sts, upload(t, client, byte(i)))
		}
		time.Sleep(2 * time.Second)
		larger := func() int {
			server.background.mu.Lock()
			defer server.background.mu.Unlock()
			return server.background.extra
		}
		server.streamLock.Lock()
		for _, st := range server.streams {
			st.SetBackground()
		}
		server.streamLock.Unlock()
		time.Sleep(2 * time.Second)
		if n := larger(); n != most {
			t.Errorf("%d streams have the larger window, want %d", n, most)
		}
		for _, st := range sts {
			st.Reset()
		}
		time.Sleep(time.Second)
		if n := larger(); n != 0 {
			t.Errorf("%d streams still do once all have ended", n)
		}
	})
}

// A stream whose reader has stopped takes no turns from the rest.
func TestBackgroundStalledReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := sessions(t, 10*megabit, 20*time.Millisecond, 4<<20)
		for i := range 8 {
			upload(t, client, byte(i))
			if _, err := server.AcceptStream(); err != nil {
				t.Fatal(err)
			}
		}
		got := serve(server.Accept)
		upload(t, client, 8)
		time.Sleep(10 * time.Second)
		before, _ := received(got)
		time.Sleep(10 * time.Second)
		after, _ := received(got)
		if used := float64(after-before) / 10 / (10 * megabit); used < 0.8 {
			t.Errorf("the one stream that is read gets %.0f%% of the path", 100*used)
		}
	})
}

// Ordinary streams that fill the path leave background ones a little of it.
func TestBackgroundNotStarved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := sessions(t, 10*megabit, 20*time.Millisecond, 64<<10)
		got := serve(server.Accept)
		for range 4 {
			st, err := client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				_, _ = st.Write([]byte{'b', 'x'})
				for b := make([]byte, 32<<10); ; {
					if _, err := st.Write(b); err != nil {
						return
					}
				}
			}()
		}
		upload(t, client, 'y')
		time.Sleep(30 * time.Second)
		n, ok := got.Load(byte('y'))
		if !ok || n.(*atomic.Int64).Load() < 64<<10 {
			t.Errorf("the background stream got nothing in 30 s")
		}
	})
}

func TestReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, background := range []bool{false, true} {
			client, server := sessions(t, 10*megabit, 20*time.Millisecond, 4<<20)
			a, err := client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			b, err := server.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			if background {
				a.SetBackground()
				b.SetBackground()
			}
			wrote := make(chan error)
			go func() {
				for {
					if _, err := a.Write(make([]byte, 64<<10)); err != nil {
						wrote <- err
						return
					}
				}
			}()
			time.Sleep(time.Second)
			a.Reset()
			a.Reset()
			a.Settle()
			select {
			case <-a.Gone():
			default:
				t.Error("the stream was not gone after its reset")
			}
			select {
			case <-b.Gone():
			default:
				t.Error("the reset had settled before the peer saw it")
			}
			if err := <-wrote; !errors.Is(err, ErrConnectionReset) {
				t.Errorf("this side's write: %v", err)
			}
			time.Sleep(time.Second)
			_, rerr := b.Read(make([]byte, 1))
			_, werr := b.Write(make([]byte, 1))
			if !errors.Is(rerr, ErrConnectionReset) || !errors.Is(werr, ErrConnectionReset) {
				t.Errorf("the peer's read and write: %v, %v", rerr, werr)
			}
			if n, m := client.NumStreams(), server.NumStreams(); n+m != 0 {
				t.Errorf("%d and %d streams are left", n, m)
			}
			_, _ = client.Close(), server.Close()
		}
	})
}

// A background stream closed for writing still receives, for as long as the
// peer takes; a closed one is given up on.
func TestBackgroundCloseWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := sessions(t, 10*megabit, 20*time.Millisecond, 4<<20)
		a, err := client.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		a.SetBackground()
		b, err := server.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Write([]byte("last")); err != nil {
			t.Fatal(err)
		}
		_ = a.CloseWrite()
		if got, err := io.ReadAll(b); string(got) != "last" || err != nil {
			t.Errorf("the peer read %q, %v", got, err)
		}
		time.Sleep(time.Hour)
		if _, err := b.Write([]byte("late")); err != nil {
			t.Error(err)
		}
		if _, err := io.ReadFull(a, make([]byte, 4)); err != nil {
			t.Errorf("an hour after closing for writing: %v", err)
		}
		_ = a.Close()
		time.Sleep(time.Hour)
		if n := client.NumStreams(); n != 0 {
			t.Errorf("%d streams are left an hour after Close", n)
		}
	})
}

// recorder keeps what a session writes.
type recorder struct {
	pathEnd
	mu  sync.Mutex
	out []byte
}

func (r *recorder) Write(b []byte) (int, error) {
	r.mu.Lock()
	r.out = append(r.out, b...)
	r.mu.Unlock()
	return r.pathEnd.Write(b)
}

// With no background streams a session sends what upstream's does, and a
// background stream and a reset are what upstream's takes them for. It is all
// one bubble because upstream's sessions share their timers.
func TestUpstream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		quiet := upstream.DefaultConfig()
		quiet.LogOutput = io.Discard
		connect := func() (rec *recorder, server *upstream.Session) {
			a, b := newPath(10*megabit, 20*time.Millisecond, 64<<10), newPath(10*megabit, 20*time.Millisecond, 64<<10)
			server, err := upstream.Server(pathEnd{in: b, out: a}, quiet)
			if err != nil {
				t.Fatal(err)
			}
			return &recorder{pathEnd: pathEnd{in: a, out: b}}, server
		}

		sends := func(client func(io.ReadWriteCloser) (open func() (net.Conn, error), end func() error)) []byte {
			rec, server := connect()
			go func() {
				for {
					c, err := server.Accept()
					if err != nil {
						return
					}
					go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
				}
			}()
			open, end := client(rec)
			for i := range 3 {
				st, err := open()
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					_, _ = st.Write(bytes.Repeat([]byte{byte(i)}, 700<<10))
					_ = st.Close()
				}()
				if n, err := io.Copy(io.Discard, st); n != 700<<10 || err != nil {
					t.Errorf("echoed %d bytes, %v", n, err)
				}
			}
			time.Sleep(2 * time.Minute) // idle, with keepalives
			_, _ = end(), server.Close()
			return rec.out
		}
		ours := sends(func(c io.ReadWriteCloser) (func() (net.Conn, error), func() error) {
			s, err := Client(c, quietConfig())
			if err != nil {
				t.Fatal(err)
			}
			return s.Open, s.Close
		})
		theirs := sends(func(c io.ReadWriteCloser) (func() (net.Conn, error), func() error) {
			s, err := upstream.Client(c, quiet)
			if err != nil {
				t.Fatal(err)
			}
			return s.Open, s.Close
		})
		if !bytes.Equal(ours, theirs) {
			t.Errorf("%d bytes sent, where upstream sends %d", len(ours), len(theirs))
		}

		rec, server := connect()
		client, err := Client(rec, quietConfig())
		if err != nil {
			t.Fatal(err)
		}
		st, err := client.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		st.SetBackground()
		peer, err := server.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		sent := bytes.Repeat([]byte("0123456789"), 100<<10)
		go func() { _, _ = st.Write(sent); _, _ = st.Write(sent) }()
		got := make([]byte, len(sent))
		if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, sent) {
			t.Errorf("a background stream's bytes did not arrive: %v", err)
		}
		time.Sleep(time.Second)
		st.Reset()
		if _, err := io.Copy(io.Discard, peer); !errors.Is(err, upstream.ErrConnectionReset) {
			t.Errorf("the peer's read after a reset: %v", err)
		}
		if _, err := client.Ping(); err != nil {
			t.Error(err)
		}
		_, _ = client.Close(), server.Close()
	})
}

// A path that takes longer than a ping may wait to carry what is queued on it,
// both ways, does not end the session while bytes keep arriving.
func TestKeepaliveFullPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := func() *Config {
			c := quietConfig()
			c.KeepAliveInterval, c.ConnectionWriteTimeout = 5*time.Second, 5*time.Second
			c.MaxStreamWindowSize = 8 << 20
			return c
		}
		// 4 MiB at 1 Mbit/s is more than 30 s.
		a, b := newPath(megabit, 40*time.Millisecond, 4<<20), newPath(megabit, 40*time.Millisecond, 4<<20)
		client, err := Client(pathEnd{in: a, out: b}, config())
		if err != nil {
			t.Fatal(err)
		}
		server, err := Server(pathEnd{in: b, out: a}, config())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = client.Close(), server.Close() })
		bulk := func(st *Stream) {
			go func() { _, _ = io.Copy(io.Discard, st) }()
			go func() {
				for b := make([]byte, 64<<10); ; {
					if _, err := st.Write(b); err != nil {
						return
					}
				}
			}()
		}
		for range 2 {
			st, err := client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			bulk(st)
			peer, err := server.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			bulk(peer)
		}
		time.Sleep(2 * time.Minute)
		if client.IsClosed() || server.IsClosed() {
			t.Errorf("the session ended: client %v, server %v", client.IsClosed(), server.IsClosed())
		}
		// Once nothing arrives, it does end.
		a.mu.Lock()
		a.buffer = 0
		a.mu.Unlock()
		b.mu.Lock()
		b.buffer = 0
		b.mu.Unlock()
		time.Sleep(2 * time.Minute)
		if !client.IsClosed() || !server.IsClosed() {
			t.Errorf("a session whose peer sends nothing is still open: client %v, server %v", !client.IsClosed(), !server.IsClosed())
		}
	})
}

// A background stream whose session ends reads a reset, unless its peer had
// ended it first; an ordinary one reads an end of file either way.
func TestSessionEndResets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			background, peerClosed bool
			want                   error
		}{
			{true, false, ErrConnectionReset},
			{true, true, io.EOF},
			{false, false, io.EOF},
		} {
			client, server := sessions(t, 10*megabit, 20*time.Millisecond, 4<<20)
			a, err := client.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			b, err := server.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			if tc.background {
				a.SetBackground()
			}
			if tc.peerClosed {
				_ = b.Close()
			}
			time.Sleep(time.Second)
			_ = server.Close()
			time.Sleep(time.Second)
			_, err = io.ReadAll(a)
			if errors.Is(tc.want, io.EOF) && err == nil {
				err = io.EOF
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("background %v, the peer closed it %v: read %v, want %v", tc.background, tc.peerClosed, err, tc.want)
			}
			_ = client.Close()
		}
	})
}
