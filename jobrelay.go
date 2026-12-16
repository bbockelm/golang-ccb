package ccbserver

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// The relay of a job's flow.
//
// A daemon's relay ends soon after one side has finished sending, because the
// other is a daemon too. A job's flow may go anywhere and do anything TCP
// lets it, so its relay changes nothing the job could notice: a flow of which
// one half has ended goes on for as long as the other is used, and a side that
// resets the flow resets it at the other side too, where a clean end would say
// that all there was had arrived.

const (
	// jobHalfOpenIdle is how long a flow of which one half has ended lasts with
	// nothing moving.
	jobHalfOpenIdle = time.Hour

	// jobUnusedIdle is that for a flow that never carried anything. One whose
	// opener gave up before it was open looks like this.
	jobUnusedIdle = 2 * time.Minute

	// jobLinger is how long what one side sent may take to reach the other once
	// that has stopped taking part. A server that refuses an upload answers,
	// closes, and resets what still comes: the answer must not be lost for it.
	jobLinger = 5 * time.Second

	// jobRelayPoll is how often a relay that moves nothing looks whether its
	// connections still stand.
	jobRelayPoll = time.Second
)

// What a connection may do beyond a net.Conn's methods. A carrier's streams and
// the job's end of a flow do all of it.
type (
	// resetter ends a connection so that its peer sees that it was cut short.
	resetter interface{ Reset() }
	// goner closes a channel when the connection has been reset or lost.
	goner interface{ Gone() <-chan struct{} }
	// settler waits, after Reset, until the peer has had time to see it.
	settler interface{ Settle() }
)

// reset ends c, with a reset if it has one.
func reset(c net.Conn) {
	switch c := c.(type) {
	case resetter:
		c.Reset()
		return
	case *net.TCPConn:
		_ = c.SetLinger(0)
	}
	_ = c.Close()
}

// goneOf is c's Gone, or a channel that is never closed.
func goneOf(c net.Conn) <-chan struct{} {
	if g, ok := c.(goner); ok {
		return g.Gone()
	}
	return nil
}

// writeNoter notes that a write to it failed.
type writeNoter struct {
	net.Conn
	failed bool
}

func (w *writeNoter) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	w.failed = w.failed || err != nil
	return n, err
}

// errJobFlowCut is why a relay ended that had no error of its own: a
// connection was reset or lost while nothing was using it, or the job's
// network ended.
var errJobFlowCut = errors.New("the flow was cut short")

// relayJob is spliceConnsCounting for a job's flow. It ends when ctx does, too.
// When the flow was cut short, it returns once the target's end of it has had
// time to end.
func relayJob(ctx context.Context, requester, target net.Conn, stats *brokerStats, n *relayBytes, lims ...*rate.Limiter) spliceStats {
	start := time.Now()
	pace, stopPacing := context.WithCancel(context.Background())
	defer stopPacing()

	ends := make(chan jobHalfEnd, 2)
	var copying sync.WaitGroup
	copying.Go(func() { ends <- copyJobHalf(pace, requester, target, &n.toRequester, sideToRequester, lims) })
	copying.Go(func() { ends <- copyJobHalf(pace, target, requester, &n.toTarget, sideToTarget, lims) })
	copied := make(chan struct{})
	go func() { copying.Wait(); close(copied) }()
	counted := stats.countBytes(copied, &n.toRequester, &n.toTarget)

	var st spliceStats
	running, first := 2, ""
	// sentAll has the ends that have sent all they had, and the other end got
	// it.
	sentAll := map[net.Conn]bool{}

	// Once one end takes no more, what it sent before may still be on its way
	// to the other, which is to have it before it is told. Until then what
	// other sends goes nowhere.
	var (
		other     net.Conn
		lingering <-chan time.Time
		dropped   = make(chan error, 1)
		otherDone bool
	)
	linger := func(c net.Conn) {
		other, lingering = c, time.After(jobLinger)
		go func() {
			_, err := io.Copy(io.Discard, c)
			dropped <- err
		}()
	}
	// lost is that c no longer stands. It reports whether the flow is over.
	lost := func(c, peer net.Conn) bool {
		if !sentAll[c] {
			return true
		}
		if other == nil {
			linger(peer)
		}
		return other == c
	}

	requesterGone, targetGone := goneOf(requester), goneOf(target)
	movedAt, moved := start, int64(0)
	poll := time.NewTicker(jobRelayPoll)
	defer poll.Stop()
	for over := false; !over && (running > 0 || other != nil && !otherDone); {
		select {
		case e := <-ends:
			running--
			movedAt = time.Now()
			if first == "" {
				first = e.side
			}
			st.NoHalfClose = st.NoHalfClose || e.noHalf
			if e.err != nil && st.Err == nil {
				st.Err, st.Side = e.err, e.side
			}
			switch {
			case e.err == nil:
				sentAll[e.src] = true
			case !e.dstFailed:
				over = true
			case other == nil:
				linger(e.src)
			default:
				over = other == e.dst
			}
		case err := <-dropped:
			otherDone, over = true, err != nil
		case <-lingering:
			over = true
		case <-requesterGone:
			requesterGone, over = nil, lost(requester, target)
		case <-targetGone:
			targetGone, over = nil, lost(target, requester)
		case <-ctx.Done():
			over = true
		case now := <-poll.C:
			switch m := n.toRequester.Load() + n.toTarget.Load(); {
			case m != moved:
				moved, movedAt = m, now
			case other != nil:
			case tcpFailed(requester):
				over = lost(requester, target)
			case tcpFailed(target):
				over = lost(target, requester)
			case running == 1:
				idle := jobHalfOpenIdle
				if moved == 0 {
					idle = jobUnusedIdle
				}
				if now.Sub(movedAt) >= idle {
					st.Truncated, st.HalfOpen, st.Side = true, true, otherSide(first)
					over = true
				}
			}
		}
	}

	// An end that sent all it had and got all there was is closed.
	whole := sentAll[requester] && sentAll[target]
	for _, c := range []net.Conn{requester, target} {
		if whole || c == other && otherDone && running == 0 {
			_ = c.Close()
		} else {
			reset(c)
		}
	}
	stopPacing() // a direction still waiting on a bucket gives up now
	<-counted
	if s, ok := target.(settler); ok {
		s.Settle()
	}
	if !whole && st.Err == nil && !st.Truncated {
		st.Err, st.Side = errJobFlowCut, "relay"
	}
	st.ToRequester, st.ToTarget, st.Duration = n.toRequester.Load(), n.toTarget.Load(), time.Since(start)
	return st
}

// jobHalfEnd is how one direction of a job's flow ended.
type jobHalfEnd struct {
	side     string
	src, dst net.Conn
	err      error
	// dstFailed is that dst took no more of what src sends. Where the kernel
	// does the copying it does not say which of them failed, and this is the
	// guess that loses nothing.
	dstFailed bool
	noHalf    bool // dst cannot half-close
}

func copyJobHalf(pace context.Context, dst, src net.Conn, n *atomic.Int64, side string, lims []*rate.Limiter) jobHalfEnd {
	e := jobHalfEnd{side: side, src: src, dst: dst}
	r := newThrottledReader(pace, src, lims)
	if len(lims) == 0 && tcpBoth(dst, src) {
		e.err = copyCounting(dst, src, n, r, false)
		e.dstFailed = e.err != nil
	} else {
		w := &writeNoter{Conn: dst}
		e.err = copyCounting(w, src, n, r, true)
		e.dstFailed = w.failed
	}
	if e.err == nil {
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			e.noHalf = true
		}
	}
	return e
}

func tcpBoth(a, b net.Conn) bool {
	_, ok1 := a.(*net.TCPConn)
	_, ok2 := b.(*net.TCPConn)
	return ok1 && ok2
}
