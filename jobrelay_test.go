package ccbserver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// endConn is one end of a connection in memory that does what TCP does: its
// halves end one at a time, and it can be reset.
type endConn struct {
	in, out *half
	gone    chan struct{} // both ends'
	once    *sync.Once
	settled chan struct{} // if set, what Settle waits for
}

// half holds what one end sent and the other has not read.
type half struct {
	mu     sync.Mutex
	change *sync.Cond
	max    int
	data   []byte
	eof    bool
	err    error
}

var errEndReset = errors.New("reset by peer")

func newHalf(size int) *half {
	h := &half{max: size}
	h.change = sync.NewCond(&h.mu)
	return h
}

func endConns(size int) (a, b *endConn) {
	x, y := newHalf(size), newHalf(size)
	a = &endConn{in: x, out: y, gone: make(chan struct{}), once: new(sync.Once)}
	return a, &endConn{in: y, out: x, gone: a.gone, once: a.once}
}

func (c *endConn) Read(p []byte) (int, error) {
	h := c.in
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.data) == 0 && !h.eof && h.err == nil {
		h.change.Wait()
	}
	switch {
	case h.err != nil:
		return 0, h.err
	case len(h.data) == 0:
		return 0, io.EOF
	}
	n := copy(p, h.data)
	h.data = h.data[n:]
	h.change.Broadcast()
	return n, nil
}

func (c *endConn) Write(p []byte) (int, error) {
	h := c.out
	h.mu.Lock()
	defer h.mu.Unlock()
	sent := 0
	for sent < len(p) {
		for len(h.data) >= h.max && h.err == nil {
			h.change.Wait()
		}
		if h.err != nil {
			return sent, h.err
		}
		n := min(len(p)-sent, h.max-len(h.data))
		h.data = append(h.data, p[sent:sent+n]...)
		sent += n
		h.change.Broadcast()
	}
	return sent, nil
}

func (h *half) end(eof bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.eof, h.err = h.eof || eof, errors.Join(h.err, err)
	h.change.Broadcast()
}

func (c *endConn) CloseWrite() error { c.out.end(true, nil); return nil }

// Close leaves the peer what was sent, and refuses what it sends.
func (c *endConn) Close() error {
	c.out.end(true, nil)
	c.in.end(false, net.ErrClosed)
	return nil
}

func (c *endConn) Reset() {
	c.once.Do(func() {
		c.in.end(false, errEndReset)
		c.out.end(false, errEndReset)
		close(c.gone)
	})
}

func (c *endConn) Gone() <-chan struct{} { return c.gone }
func (c *endConn) Settle() {
	if c.settled != nil {
		<-c.settled
	}
}

func (*endConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*endConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*endConn) SetDeadline(time.Time) error      { return nil }
func (*endConn) SetReadDeadline(time.Time) error  { return nil }
func (*endConn) SetWriteDeadline(time.Time) error { return nil }

// jobRelay is a relay between a job and a server, in a bubble.
type jobRelay struct {
	job, server *endConn
	target      *endConn // the relay's end of the server's connection
	end         context.CancelFunc
	done        chan spliceStats
}

func startJobRelay(t *testing.T, size int) *jobRelay {
	r := &jobRelay{done: make(chan spliceStats, 1)}
	job, requester := endConns(size)
	server, target := endConns(size)
	r.job, r.server, r.target = job, server, target
	ctx, cancel := context.WithCancel(t.Context())
	r.end = cancel
	t.Cleanup(func() { cancel(); job.Reset(); server.Reset() })
	go func() { r.done <- relayJob(ctx, requester, target, nil, new(relayBytes)) }()
	return r
}

// ended returns how the relay ended, which it is to have done.
func (r *jobRelay) ended(t *testing.T) spliceStats {
	t.Helper()
	synctest.Wait()
	select {
	case st := <-r.done:
		return st
	default:
		t.Fatal("the relay has not ended")
		return spliceStats{}
	}
}

func (r *jobRelay) wantRunning(t *testing.T) {
	t.Helper()
	synctest.Wait()
	select {
	case st := <-r.done:
		t.Fatalf("the relay ended: %s", st.Reason())
	default:
	}
}

func send(t *testing.T, c net.Conn, what string) {
	t.Helper()
	if _, err := io.WriteString(c, what); err != nil {
		t.Errorf("sending %q: %v", what, err)
	}
}

func wantRead(t *testing.T, who string, c net.Conn, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
		t.Errorf("%s read %q, %v; want %q", who, got, err, want)
	}
}

// wantEnd checks what comes next: the end, or with reset, an error.
func wantEnd(t *testing.T, who string, c net.Conn, reset bool) {
	t.Helper()
	n, err := c.Read(make([]byte, 1))
	if n != 0 || err == nil || errors.Is(err, io.EOF) == reset {
		t.Errorf("%s read %d bytes, %v; a reset is %v", who, n, err, reset)
	}
}

// A job that has sent all it has gets its answer however long that takes, and
// all of it.
func TestJobFlowHalfOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := startJobRelay(t, 1<<10)
		send(t, r.job, "question")
		_ = r.job.CloseWrite()
		wantRead(t, "the server", r.server, "question")
		wantEnd(t, "the server", r.server, false)
		for range 3 {
			time.Sleep(jobHalfOpenIdle - time.Minute)
			r.wantRunning(t)
			send(t, r.server, "part")
			wantRead(t, "the job", r.job, "part")
		}
		_ = r.server.CloseWrite()
		wantEnd(t, "the job", r.job, false)
		if st := r.ended(t); !st.OK() || st.ToRequester != 12 || st.ToTarget != 8 {
			t.Errorf("the relay ended with %+v", st)
		}
	})
}

// A half-open flow that nobody uses any more is reset.
func TestJobFlowHalfOpenIdle(t *testing.T) {
	for _, used := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			r := startJobRelay(t, 1<<10)
			idle := jobUnusedIdle
			if used {
				send(t, r.job, "question")
				idle = jobHalfOpenIdle
			}
			_ = r.job.CloseWrite()
			time.Sleep(idle - 2*jobRelayPoll)
			r.wantRunning(t)
			time.Sleep(4 * jobRelayPoll)
			if st := r.ended(t); st.OK() || !st.HalfOpen || st.Side != sideToRequester {
				t.Errorf("used %v: the relay ended with %+v", used, st)
			}
			wantEnd(t, "the job", r.job, true)
		})
	}
}

// With both halves open a flow lasts, used or not.
func TestJobFlowIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := startJobRelay(t, 1<<10)
		time.Sleep(10 * jobHalfOpenIdle)
		send(t, r.job, "still here")
		wantRead(t, "the server", r.server, "still here")
	})
}

// A reset by one end is a reset at the other, which would take a clean end for
// all there was. It is noticed though both ends have stopped reading.
func TestJobFlowReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, full := range []bool{false, true} {
			for _, byJob := range []bool{false, true} {
				r := startJobRelay(t, 1<<10)
				who, c, peer := "the job", r.job, r.server
				if !byJob {
					who, c, peer = "the server", r.server, r.job
				}
				if full {
					go func() { _, _ = c.Write(make([]byte, 1<<20)) }()
					go func() { _, _ = peer.Write(make([]byte, 1<<20)) }()
				} else {
					send(t, c, "partial")
					wantRead(t, "the peer of "+who, peer, "partial")
				}
				r.wantRunning(t)
				c.Reset()
				if st := r.ended(t); st.OK() {
					t.Errorf("%s reset the flow, full %v, and the relay ended well", who, full)
				}
				if _, err := io.Copy(io.Discard, peer); err == nil {
					t.Errorf("%s reset the flow, full %v, and its peer saw it end", who, full)
				}
			}
		}
	})
}

// The end of the job's network resets its flows at the server.
func TestJobFlowEndsWithItsNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := startJobRelay(t, 1<<10)
		send(t, r.job, "partial")
		wantRead(t, "the server", r.server, "partial")
		r.end()
		if st := r.ended(t); st.OK() {
			t.Error("the relay ended well")
		}
		wantEnd(t, "the server", r.server, true)
	})
}

// A relay that cut a flow short goes on, and holds its place, until the
// target's end has gone.
func TestJobFlowSettles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := startJobRelay(t, 1<<10)
		r.target.settled = make(chan struct{})
		r.job.Reset()
		time.Sleep(time.Second)
		r.wantRunning(t)
		close(r.target.settled)
		r.ended(t)
	})
}

// A server that answers before it has read everything, and then takes no more,
// has its answer delivered first.
func TestJobFlowAnsweredEarly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, keepsSending := range []bool{false, true} {
			r := startJobRelay(t, 1<<10)
			go func() {
				for {
					if _, err := r.job.Write(make([]byte, 100)); err != nil {
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()
			answer := bytes.Repeat([]byte("no "), 300)
			wantRead(t, "the server", r.server, string(make([]byte, 50)))
			_, _ = r.server.Write(answer)
			_ = r.server.Close() // with some unread
			time.Sleep(time.Second)
			wantRead(t, "the job", r.job, string(answer))
			wantEnd(t, "the job", r.job, false)
			if !keepsSending {
				_ = r.job.Close()
				r.ended(t)
				continue
			}
			time.Sleep(jobLinger)
			r.ended(t)
			if _, err := r.job.Write([]byte("x")); err == nil {
				t.Error("the job may go on sending")
			}
		}
	})
}

// Between TCP connections the kernel tells of resets.
func TestJobFlowOverTCP(t *testing.T) {
	start := func(t *testing.T) (job, server net.Conn, ended func()) {
		job, requester := tcpPair(t)
		server, target := tcpPair(t)
		done := make(chan spliceStats, 1)
		go func() { done <- relayJob(t.Context(), requester, target, nil, new(relayBytes)) }()
		ended = func() {
			t.Helper()
			select {
			case <-done:
			case <-time.After(time.Minute):
				t.Fatal("the relay goes on")
			}
		}
		return job, server, ended
	}
	t.Run("reset", func(t *testing.T) {
		job, server, ended := start(t)
		send(t, server, "partial")
		wantRead(t, "the job", job, "partial")
		reset(server)
		wantEnd(t, "the job", job, true)
		ended()
	})
	t.Run("reset unread", func(t *testing.T) {
		job, server, ended := start(t)
		for _, c := range []net.Conn{job, server} {
			go func() { _, _ = c.Write(make([]byte, 64<<20)) }()
		}
		// Let both directions fill, so that the relay is only writing.
		time.Sleep(200 * time.Millisecond)
		reset(server)
		ended()
		if _, err := io.Copy(io.Discard, job); err == nil {
			t.Error("the job's connection ended cleanly")
		}
	})
	t.Run("answered early", func(t *testing.T) {
		job, server, ended := start(t)
		go func() {
			for {
				if _, err := job.Write(make([]byte, 1<<10)); err != nil {
					return
				}
			}
		}()
		_, _ = io.ReadFull(server, make([]byte, 10))
		send(t, server, "too large")
		_ = server.(*net.TCPConn).CloseWrite()
		wantRead(t, "the job", job, "too large")
		wantEnd(t, "the job", job, false)
		_ = server.Close() // which resets it
		_ = job.Close()
		ended()
	})
}

// A half whose source was reset passes the reset on, though a write to the
// source took the error from the kernel first.
func TestJobHalfFindsAResetAWriteTook(t *testing.T) {
	src, peer := tcpPair(t)
	dst, far := tcpPair(t)
	reset(peer)
	for deadline := time.Now().Add(5 * time.Second); !tcpAborted(src); {
		if time.Now().After(deadline) {
			t.Fatal("the reset never arrived")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := src.Write([]byte("x")); err == nil {
		t.Fatal("a write to a reset connection went")
	}
	e := copyJobHalf(t.Context(), dst, src, new(atomic.Bool), new(atomic.Bool), new(atomic.Int64), sideToRequester, nil)
	if !errors.Is(e.err, syscall.ECONNRESET) || e.dstFailed {
		t.Errorf("the half ended with %v, the destination failed %v; want a reset of the source", e.err, e.dstFailed)
	}
	_ = far.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := far.Read(make([]byte, 1)); errors.Is(err, io.EOF) {
		t.Error("the destination was told that all had arrived")
	}
}

// A job whose flow is given up on leaves none behind at the exit.
func TestJobFlowGivenUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, exit, _ := bubbleJobBrokers(t, Limits{}, Limits{})
		var mu sync.Mutex
		var streams []*endConn
		local.srv.outbound.(*nextHopTransport).dial = func(context.Context, string) (net.Conn, error) {
			near, far := endConns(64 << 10)
			mu.Lock()
			streams = append(streams, near)
			mu.Unlock()
			go func() {
				_ = exit.srv.srv.ServeConn(exit.ctx, addrConn{Conn: far, remote: &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 1}})
			}()
			return near, nil
		}
		err := local.srv.JobNetwork().Relay(t.Context(), JobFlow{Network: "tcp", Dst: netip.MustParseAddrPort("93.184.216.34:80")},
			func() (net.Conn, error) { return nil, errors.New("the job has gone") })
		if err == nil {
			t.Error("a flow nobody took was relayed")
		}
		if len(streams) != 1 {
			t.Fatalf("%d streams were opened", len(streams))
		}
		select {
		case <-streams[0].gone:
		default:
			t.Error("its stream was not reset")
		}
		time.Sleep(2 * jobUnusedIdle)
		if n := relaysHeld(exit); n != 0 {
			t.Errorf("the exit holds %d relays", n)
		}
	})
}
