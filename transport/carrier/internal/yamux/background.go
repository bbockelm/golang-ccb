package yamux

import (
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Background streams carry what must not get in the way of a session's other
// streams. Three things keep them out of it:
//
//   - The writer takes their frames last, whatever else is waiting, and pings
//     first. Between themselves they take turns, a frame at a time.
//   - What they have on its way to the peer is bounded by what delays the
//     session's pings by at most backgroundDelay. Anything more would wait in
//     the buffers below this one -- the kernel's, a proxy's -- ahead of
//     whatever the other streams send next, where the writer's order is no help.
//   - A stream is given more to have on its way than others are only while
//     there is room in a budget for the session, as it is also what a stream
//     whose reader stops can hold here.

const (
	// backgroundFrame is the most a background stream sends in a turn.
	backgroundFrame = 16 << 10

	// backgroundDelay is how much later than on an idle session a ping may be
	// answered for the sake of background streams.
	backgroundDelay = 50 * time.Millisecond

	// What background streams may have on its way to the peer, all together:
	// to begin with, and the limits it moves between.
	backgroundStart = 64 << 10
	backgroundMin   = 2 * backgroundFrame
	backgroundMax   = 16 << 20

	// backgroundProbe is how often the time of a ping on an idle session is
	// measured again, for which background streams pause.
	backgroundProbe = time.Minute

	// backgroundPings is how many pings may be measuring at once. More than one
	// is what keeps a long path full.
	backgroundPings = 8

	// backgroundTurns is how many other frames may go ahead of a waiting
	// background one. It keeps a session full of others from stopping them.
	backgroundTurns = 16

	// A background stream that has received backgroundBulk may be given
	// backgroundWindow above Config.MaxStreamWindowSize, while the session has
	// given no more than backgroundWindows of it.
	backgroundBulk    = 1 << 20
	backgroundWindow  = 768 << 10
	backgroundWindows = 32 << 20
)

// background is what a session's background streams share.
type background struct {
	sess *Session
	on   atomic.Bool // there has been one

	pings  chan *sendReady
	frames chan *sendReady
	ahead  int // other frames sent while a background one waited; the writer's

	mu      sync.Mutex
	extra   int // the streams that have backgroundWindow
	window  uint64
	granted uint64 // bytes let go, of which
	wrote   uint64 // are written, of which
	acked   uint64 // have reached the peer
	waiting []*turn
	limited bool // a stream has waited since the last measurement

	measuring int           // pings
	marked    uint64        // wrote, at the last of them
	idle      time.Duration // a ping's time on an idle session
	idleAt    time.Time
	probing   bool // paused, to measure it
}

// turn is a stream's wait to send n bytes. ready is closed when they are
// granted.
type turn struct {
	n     uint64
	ready chan struct{}
}

type backgroundStream struct {
	on   atomic.Bool
	read atomic.Int64

	// background.mu guards these.
	extra bool // it has backgroundWindow
	gone  bool
}

func (b *background) init(s *Session) {
	b.sess = s
	b.pings = make(chan *sendReady, 64)
	b.frames = make(chan *sendReady, 64)
	b.window = backgroundStart
}

// SetBackground makes s a background stream, for good.
func (s *Stream) SetBackground() {
	if !s.bg.on.CompareAndSwap(false, true) {
		return
	}
	b := &s.session.background
	if b.on.CompareAndSwap(false, true) {
		b.mu.Lock()
		b.probing = true
		b.measureLocked()
		b.mu.Unlock()
	}
}

// CloseWrite ends this side's sending. The stream of a background flow stays
// open for as long as the peer sends, or Close is called.
func (s *Stream) CloseWrite() error { return s.close(!s.bg.on.Load()) }

// Reset ends the stream both ways at once. The peer's reads and writes, and
// this side's, fail with ErrConnectionReset.
func (s *Stream) Reset() {
	s.stateLock.Lock()
	switch s.state {
	case streamClosed, streamReset:
		s.stateLock.Unlock()
		return
	}
	s.state = streamReset
	if s.closeTimer != nil {
		s.closeTimer.Stop()
	}
	s.settled = make(chan struct{})
	s.stateLock.Unlock()
	s.notifyWaiting()
	s.fail()
	s.session.closeStream(s.id)
	go func() {
		defer close(s.settled)
		hdr := header(make([]byte, headerSize))
		hdr.encode(typeWindowUpdate, flagRST, s.id, 0)
		if s.session.waitForSend(hdr, nil) == nil {
			_, _ = s.session.Ping()
		}
	}()
}

// Settle waits, after Reset, until the peer has had time to see it.
func (s *Stream) Settle() {
	s.stateLock.Lock()
	settled := s.settled
	s.stateLock.Unlock()
	if settled != nil {
		<-settled
	}
}

// endOfStream is what a read past the last byte returns. A background stream
// tells an end that its peer did not send, because the session failed, from one
// that it did.
func (s *Stream) endOfStream() error {
	s.stateLock.Lock()
	defer s.stateLock.Unlock()
	if s.cut && s.bg.on.Load() {
		return ErrConnectionReset
	}
	return io.EOF
}

// Gone returns a channel that is closed when the stream has been reset, by
// either end, or its session has ended. It tells who waits for something else
// what the stream's reads and writes would.
func (s *Stream) Gone() <-chan struct{} { return s.gone }

func (s *Stream) fail() { s.goneOnce.Do(func() { close(s.gone) }) }

// dataCh is the way of s's data, and of the FIN that is to come after it.
func (s *Stream) dataCh() chan *sendReady {
	if s.bg.on.Load() {
		return s.session.background.frames
	}
	return s.session.sendCh
}

// pingCh is the way of a ping or its answer. Until there is a background
// stream it is every other frame's.
func (s *Session) pingCh() chan *sendReady {
	if s.background.on.Load() {
		return s.background.pings
	}
	return s.sendCh
}

// nextReady returns the next frame to write, or nil when the session ends.
func (s *Session) nextReady() *sendReady {
	b := &s.background
	select {
	case r := <-b.pings:
		return r
	default:
	}
	if len(b.frames) == 0 {
		b.ahead = 0
	}
	if b.ahead < backgroundTurns {
		select {
		case r := <-s.sendCh:
			b.ahead++
			return r
		default:
		}
	}
	b.ahead = 0
	select {
	case r := <-b.frames:
		return r
	default:
	}
	select {
	case r := <-b.pings:
		return r
	case r := <-s.sendCh:
		return r
	case r := <-b.frames:
		return r
	case <-s.shutdownCh:
		return nil
	}
}

// writeBackground sends p, which the stream's window has room for, when it is
// the stream's turn. It sends nothing, and returns no error, if the stream
// closes first.
func (s *Stream) writeBackground(p []byte) (int, error) {
	b := &s.session.background
	n := uint64(len(p))
	if ok, err := b.wait(s, n); !ok {
		return 0, err
	}
	hdr := header(make([]byte, headerSize))
	hdr.encode(typeData, s.sendFlags(), s.id, uint32(n))
	err := s.session.waitForSendVia(b.frames, &sendReady{Hdr: hdr, Body: p, Err: make(chan error, 1),
		Sent: func() { b.written(n) }})
	if err != nil {
		return 0, err
	}
	atomic.AddUint32(&s.sendWindow, ^uint32(n-1))
	return len(p), nil
}

// closed reports whether s can no longer send.
func (s *Stream) closed() bool {
	s.stateLock.Lock()
	defer s.stateLock.Unlock()
	return s.state == streamLocalClose || s.state == streamClosed || s.state == streamReset
}

// wait returns true once s may send n bytes, and false if s closes or err
// happens first.
func (b *background) wait(s *Stream, n uint64) (ok bool, err error) {
	t := &turn{n: n, ready: make(chan struct{})}
	b.mu.Lock()
	b.waiting = append(b.waiting, t)
	b.grantLocked()
	b.mu.Unlock()
	defer func() {
		if ok {
			return
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if i := slices.Index(b.waiting, t); i >= 0 {
			b.waiting = slices.Delete(b.waiting, i, i+1)
		} else {
			b.granted -= n
		}
		b.grantLocked()
	}()

	for !s.closed() {
		var timeout <-chan time.Time
		if dl := s.writeDeadline.Load().(time.Time); !dl.IsZero() {
			timer := time.NewTimer(time.Until(dl))
			defer timer.Stop()
			timeout = timer.C
		}
		select {
		case <-t.ready:
			return !s.closed(), nil
		case <-s.sendNotifyCh: // it closed, or its window or deadline moved
		case <-timeout:
			return false, ErrTimeout
		case <-b.sess.shutdownCh:
			return false, ErrSessionShutdown
		}
	}
	return false, nil
}

// grantLocked lets go what there is room for, in order.
func (b *background) grantLocked() {
	for len(b.waiting) > 0 && !b.probing {
		t := b.waiting[0]
		if b.granted-b.acked+t.n > b.window {
			b.limited = true
			return
		}
		b.granted += t.n
		close(t.ready)
		b.waiting = b.waiting[1:]
	}
}

// written counts a background frame's n bytes as they are written.
func (b *background) written(n uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.wrote += n
	if b.measuring == 0 || b.measuring < backgroundPings && b.wrote-b.marked >= max(backgroundFrame, b.window/backgroundPings) {
		b.measureLocked()
	}
}

// measureLocked sends a ping. Its answer says that what was written before it
// has reached the peer, how fast, and how long what is written now takes to.
func (b *background) measureLocked() {
	b.measuring++
	b.marked = b.wrote
	// Queued here, the ping goes next: one that waited for its own goroutine
	// could find another frame ahead of it, and take that frame's time too.
	var at time.Time
	var wrote, acked, waiting uint64
	answered := b.sess.queuePing(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		at, wrote, acked, waiting = time.Now(), b.wrote, b.acked, b.granted-b.acked
	})
	go func() {
		_, err := answered()
		now := time.Now()

		b.mu.Lock()
		defer b.mu.Unlock()
		b.measuring--
		if err == nil {
			b.learnLocked(now.Sub(at), wrote, acked, waiting == 0)
		}
		b.grantLocked()
		if b.measuring == 0 && !b.sess.IsClosed() && (b.wrote > b.acked || b.probing) {
			b.measureLocked()
		}
	}()
}

// learnLocked adjusts the window to a ping that took that long to be answered,
// sent when wrote and acked were what they are here, and, if alone, when
// nothing was on its way.
func (b *background) learnLocked(took time.Duration, wrote, acked uint64, alone bool) {
	arrived := uint64(0)
	if wrote > b.acked {
		arrived = wrote - b.acked
		b.acked = wrote
	}
	now := time.Now()
	switch {
	case alone && b.probing:
		b.idle, b.idleAt, b.probing = took, now, false
	case took < b.idle:
		b.idle = took
	}
	switch {
	case took > b.idle+backgroundDelay:
		// As much as the path carries in the time it may take.
		rate := float64(wrote-acked) / took.Seconds()
		b.window = min(b.window, uint64(rate*(b.idle+backgroundDelay).Seconds()))
		b.window = max(b.window, backgroundMin)
	case took < b.idle+backgroundDelay/2 && b.limited:
		// Less the nearer the ping came to the limit. Several pings are
		// answered before what a larger window sends reaches the path's
		// buffer: each growing by all that arrived would take the window far
		// past what it may be before the first of them told of it.
		room := b.idle + backgroundDelay/2 - took
		grow := uint64(float64(arrived) * float64(room) / float64(backgroundDelay/2))
		b.window = min(b.window+grow, backgroundMax)
	}
	b.limited = false
	if now.Sub(b.idleAt) > backgroundProbe {
		b.probing = true
	}
}

// extraWindow is how much more than others s may have on its way here.
func (b *background) extraWindow(s *Stream) uint32 {
	if !s.bg.on.Load() || s.bg.read.Load() < backgroundBulk {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !s.bg.extra {
		if s.bg.gone || (b.extra+1)*backgroundWindow > backgroundWindows {
			return 0
		}
		s.bg.extra = true
		b.extra++
	}
	return backgroundWindow
}

// returnWindow returns what extraWindow took of the session's budget, when s
// is gone.
func (b *background) returnWindow(s *Stream) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.bg.extra && !s.bg.gone {
		b.extra--
	}
	s.bg.gone = true
}
