package httpcarrier

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// pipe is the byte-stream state both ends share: a send buffer of data the peer
// has not yet acknowledged, a receive buffer of data the local reader has not
// yet consumed, and the offsets that make every exchange safe to repeat. It is
// the net.Conn the carrier hands up; the client's poll and sender loops and the
// server's request handlers move bytes in and out of it.
//
// Offsets count DATA bytes from the start of the pipe in each direction.
type pipe struct {
	mu sync.Mutex
	// changed is closed, and replaced, on every state change, so a waiter can
	// select on it alongside a deadline or a context.
	changed chan struct{}
	window  uint64

	// Send side. sbuf holds the bytes at offsets [sbase, sbase+len(sbuf)): all
	// written, none yet acknowledged as received by the peer.
	sbuf      []byte
	sbase     uint64
	peerLimit uint64 // the peer accepts data below this offset
	closing   bool   // no more writes; a FIN follows the buffered data

	// Receive side. rbuf holds received bytes not yet read; rrecvd counts every
	// byte received, so the bytes consumed are rrecvd - len(rbuf).
	rbuf    []byte
	rrecvd  uint64
	rfin    bool
	rfinOff uint64

	err    error // terminal: the pipe has failed
	closed bool  // local Close: Read and Write refuse

	rdl, wdl time.Time

	local, remote net.Addr
	closeOnce     sync.Once
	onClose       func()

	// bodyLimit, on the broker's side, is the largest request body it accepts
	// now; every ACK carries it. 0 on the client's side.
	bodyLimit uint32
	// authorized and onAuthorize: see Authorize.
	authorized  atomic.Bool
	onAuthorize func()
	// ticket is the broker-side session's admission; nil on the client's side.
	ticket *wscarrier.PipeTicket
	// budget, on the broker's side, counts the bytes in sbuf and rbuf (see
	// wscarrier.Budget): against the session's admission until its peer is
	// authorized, then against the broker's budget for authorized sessions;
	// nil otherwise. It is called with mu held.
	budget wscarrier.Budget
	// windowCap, if set, bounds the window: the broker's window for an
	// authorized session, which shrinks as authorized sessions together
	// hold more (Server.authorizedWindow). It is called with mu held.
	windowCap func() uint64
	// budgetDone is set once the session has ended (dropBudget): nothing
	// is counted for the pipe after that, even if it is authorized later.
	budgetDone bool
	// advertised is the highest receive limit this side has announced; the
	// limit never goes below it, so a window that shrinks never takes back
	// room the peer was given.
	advertised uint64
}

// windowLocked is the window now. The caller holds p.mu.
func (p *pipe) windowLocked() uint64 {
	if p.windowCap != nil {
		return min(p.window, p.windowCap())
	}
	return p.window
}

// useBudget moves what the pipe holds to b, and bounds its window by
// windowCap from now on. After dropBudget it does nothing: a session
// authorized after it ended must not count again.
func (p *pipe) useBudget(b wscarrier.Budget, windowCap func() uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.budgetDone {
		return
	}
	n := len(p.sbuf) + len(p.rbuf)
	p.unhold(n)
	p.budget = b
	_ = p.hold(n)
	p.windowCap = windowCap
	p.notifyLocked()
}

// dropBudget returns what the pipe holds to its budget, which counts nothing
// for it from then on: the session has ended.
func (p *pipe) dropBudget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.unhold(len(p.sbuf) + len(p.rbuf))
	p.budget = nil
	p.budgetDone = true
}

// hold reserves n bytes from the budget. The caller holds p.mu.
func (p *pipe) hold(n int) error {
	if p.budget == nil || n <= 0 {
		return nil
	}
	return p.budget.Reserve(n)
}

// unhold releases n bytes to the budget. The caller holds p.mu.
func (p *pipe) unhold(n int) {
	if p.budget != nil && n > 0 {
		p.budget.Release(n)
	}
}

// Ticket is the session's admission; see wscarrier.Ticketed.
func (p *pipe) Ticket() wscarrier.Ticket {
	if p.ticket == nil {
		return nil
	}
	return p.ticket.Ticket()
}

// Authorized reports whether the session's peer was authorized when it was
// admitted (it presented a verified token). See carrier.Authorizer.
func (p *pipe) Authorized() bool { return p.authorized.Load() }

// Authorize is called once a command over the pipe is authorized; on the
// broker's side it lifts the session to an authorized peer's window and
// request-body limit. See carrier.Authorizer.
func (p *pipe) Authorize() {
	if p.authorized.CompareAndSwap(false, true) && p.onAuthorize != nil {
		p.onAuthorize()
	}
}

// lift raises the window and the request-body limit, announced from the next
// ACK on.
func (p *pipe) lift(window uint64, bodyLimit uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.window = max(p.window, window)
	p.bodyLimit = max(p.bodyLimit, bodyLimit)
	p.notifyLocked()
}

// requestLimit is the largest request body the broker side accepts now.
func (p *pipe) requestLimit() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return int64(p.bodyLimit)
}

func newPipe(window, peerWindow uint64, local, remote net.Addr) *pipe {
	return &pipe{
		changed:   make(chan struct{}),
		window:    window,
		peerLimit: peerWindow,
		local:     local,
		remote:    remote,
	}
}

func (p *pipe) notifyLocked() {
	close(p.changed)
	p.changed = make(chan struct{})
}

// poke wakes everything waiting on a state change.
func (p *pipe) poke() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.notifyLocked()
}

// wait returns a channel closed at the next state change.
func (p *pipe) wait() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.changed
}

// --- net.Conn ---

func (p *pipe) Read(b []byte) (int, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return 0, net.ErrClosed
		}
		if len(p.rbuf) > 0 {
			n := copy(b, p.rbuf)
			p.unhold(n)
			p.rbuf = p.rbuf[n:]
			if len(p.rbuf) == 0 {
				p.rbuf = nil
			}
			p.notifyLocked() // the receive limit moved
			p.mu.Unlock()
			return n, nil
		}
		if p.rfin && p.rrecvd >= p.rfinOff {
			p.mu.Unlock()
			return 0, io.EOF
		}
		if p.err != nil {
			err := p.err
			p.mu.Unlock()
			return 0, err
		}
		ch, dl := p.changed, p.rdl
		p.mu.Unlock()
		if err := waitUntil(ch, dl); err != nil {
			return 0, err
		}
	}
}

func (p *pipe) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		p.mu.Lock()
		if p.closed || p.closing {
			p.mu.Unlock()
			return total, net.ErrClosed
		}
		if p.err != nil {
			err := p.err
			p.mu.Unlock()
			return total, err
		}
		if room := int(p.windowLocked()) - len(p.sbuf); room > 0 {
			n := min(room, len(b))
			if err := p.hold(n); err != nil {
				p.mu.Unlock()
				return total, err
			}
			p.sbuf = append(p.sbuf, b[:n]...)
			b = b[n:]
			total += n
			p.notifyLocked()
			p.mu.Unlock()
			continue
		}
		ch, dl := p.changed, p.wdl
		p.mu.Unlock()
		if err := waitUntil(ch, dl); err != nil {
			return total, err
		}
	}
	return total, nil
}

// Close ends the pipe locally. Buffered data and a FIN are still sent to the
// peer by whichever loop or handler carries this side's data. Unread received
// data is discarded, and so is anything more the peer sends, which opens the
// window: a peer blocked on it can deliver the rest of its data and its FIN.
func (p *pipe) Close() error {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.closing = true
		p.unhold(len(p.rbuf))
		p.rbuf = nil
		p.notifyLocked()
		p.mu.Unlock()
		if p.onClose != nil {
			p.onClose()
		}
	})
	return nil
}

func (p *pipe) LocalAddr() net.Addr  { return p.local }
func (p *pipe) RemoteAddr() net.Addr { return p.remote }

func (p *pipe) SetDeadline(t time.Time) error {
	p.mu.Lock()
	p.rdl, p.wdl = t, t
	p.notifyLocked()
	p.mu.Unlock()
	return nil
}

func (p *pipe) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.rdl = t
	p.notifyLocked()
	p.mu.Unlock()
	return nil
}

func (p *pipe) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	p.wdl = t
	p.notifyLocked()
	p.mu.Unlock()
	return nil
}

// --- the carrying side ---

// outgoing is what may be sent from offset off: up to max bytes of
// unacknowledged data, all below the peer's limit, and whether a FIN follows
// them. An off below what the peer has acknowledged starts at the acknowledged
// offset instead; start reports where the data begins.
type outgoing struct {
	start  uint64
	data   []byte // a copy
	fin    bool   // a FIN at finOff follows data
	finOff uint64
}

func (p *pipe) sendable(off uint64, max int) outgoing {
	p.mu.Lock()
	defer p.mu.Unlock()
	if off < p.sbase {
		off = p.sbase
	}
	end := p.sbase + uint64(len(p.sbuf))
	out := outgoing{start: off}
	stop := min(end, p.peerLimit, off+uint64(max))
	if stop > off {
		out.data = append([]byte(nil), p.sbuf[off-p.sbase:stop-p.sbase]...)
	}
	if p.closing && off+uint64(len(out.data)) == end {
		out.fin, out.finOff = true, end
	}
	return out
}

var errAckBeyondData = errors.New("httpcarrier: peer acknowledged data that was never sent")

// onAck applies the peer's report of its receive side: data below recvd is
// discarded from the send buffer, and the peer's limit only ever grows.
func (p *pipe) onAck(a ackParams) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	end := p.sbase + uint64(len(p.sbuf))
	if a.recvd > end {
		return fmt.Errorf("%w (offset %d, sent %d)", errAckBeyondData, a.recvd, end)
	}
	changed := false
	if a.recvd > p.sbase {
		p.unhold(int(a.recvd - p.sbase))
		p.sbuf = p.sbuf[a.recvd-p.sbase:]
		if len(p.sbuf) == 0 {
			p.sbuf = nil
		}
		p.sbase = a.recvd
		changed = true
	}
	if a.limit > p.peerLimit {
		p.peerLimit = a.limit
		changed = true
	}
	if changed {
		p.notifyLocked()
	}
	return nil
}

// onData stores data that starts at offset off. Bytes already received are
// dropped, as are bytes past the local limit; data that starts past what has
// been received leaves a gap, and is dropped whole for the peer to send again.
// It fails, storing nothing, when the budget refuses the bytes.
func (p *pipe) onData(off uint64, b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil || off > p.rrecvd {
		return nil
	}
	skip := p.rrecvd - off
	if skip >= uint64(len(b)) {
		return nil
	}
	b = b[skip:]
	room := p.limitLocked() - p.rrecvd
	if uint64(len(b)) > room {
		b = b[:room]
	}
	if len(b) == 0 {
		return nil
	}
	if !p.closed {
		if err := p.hold(len(b)); err != nil {
			return err
		}
		p.rbuf = append(p.rbuf, b...)
	}
	p.rrecvd += uint64(len(b))
	p.notifyLocked()
	return nil
}

// onFin records the peer's FIN: Read reports EOF once every byte before off
// has been read.
func (p *pipe) onFin(off uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.rfin {
		p.rfin, p.rfinOff = true, off
		p.notifyLocked()
	}
}

func (p *pipe) limitLocked() uint64 {
	return max(p.rrecvd-uint64(len(p.rbuf))+p.windowLocked(), p.advertised)
}

// ackState is this side's receive state, for an ACK or a POLL.
func (p *pipe) ackState() ackParams {
	p.mu.Lock()
	defer p.mu.Unlock()
	limit := p.limitLocked()
	p.advertised = limit
	return ackParams{recvd: p.rrecvd, limit: limit, maxBody: p.bodyLimit}
}

// fail ends the pipe with err. The first failure wins.
func (p *pipe) fail(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err == nil {
		p.err = err
		p.notifyLocked()
	}
}

func (p *pipe) failure() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// finished reports whether the peer's FIN has arrived with everything before
// it: nothing more will come from the peer.
func (p *pipe) finished() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rfin && p.rrecvd >= p.rfinOff
}

// drained reports whether Close has been called and the peer has acknowledged
// every byte written, and if so the offset of the FIN that follows them.
func (p *pipe) drained() (bool, uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closing && len(p.sbuf) == 0, p.sbase
}

// isClosed reports whether Close has been called.
func (p *pipe) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// waitUntil waits for ch, or until the deadline dl passes.
func waitUntil(ch <-chan struct{}, dl time.Time) error {
	if dl.IsZero() {
		<-ch
		return nil
	}
	d := time.Until(dl)
	if d <= 0 {
		return timeoutError{}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-t.C:
		return timeoutError{}
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "httpcarrier: i/o deadline exceeded" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// sessionAddr names one end of a session in logs; the carrier has no network
// address of its own.
type sessionAddr struct {
	url string
}

func (a sessionAddr) Network() string { return "https-carrier" }
func (a sessionAddr) String() string  { return a.url }
