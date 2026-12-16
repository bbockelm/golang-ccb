package carrier

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/bbockelm/golang-ccb/transport/carrier/internal/yamux"
)

// Budget counts bytes held for a pipe whose peer is not yet authorized. Its
// methods have the shape of cedar's stream.ReceiveBudget: Reserve before
// bytes are held, refusing them with an error, and Release once they are not.
type Budget interface {
	Reserve(n int) error
	Release(n int)
}

// WithPreAuthBudget counts the stream data yamux holds for a pipe whose peer
// must still be authorized (an Authorizer not authorized on arrival) against
// budget(pipe): what its peer has sent on each stream and the broker has not
// yet read, from streams refused over the cap until they are drained
// included. A refusal from the budget closes the pipe. Counting stops when
// the pipe is authorized. A nil budget, or a nil Budget from it, counts
// nothing.
func WithPreAuthBudget(budget func(pipe net.Conn) Budget) MuxOption {
	return func(l *MuxListener) { l.budget = budget }
}

// maxMeteredStreams bounds the streams a meter tracks at once: those yamux
// holds awaiting accept (its accept backlog) and twice the refused streams
// the listener lets drain at once (maxRefusedDraining), which covers the
// streams the listener holds. A peer that keeps more than this many open has
// its pipe closed.
var maxMeteredStreams = 2*maxRefusedDraining + yamux.DefaultConfig().AcceptBacklog

var errTooManyStreams = errors.New("carrier: too many streams on a pipe not yet authorized")

// yamux's frame header, as it is on the wire: version, type, flags, stream
// ID and length, 12 bytes in all. Only a data frame's length is followed by
// that many bytes of payload.
const (
	yamuxHeaderLen = 12
	yamuxTypeData  = 0
	yamuxFlagSYN   = 1
	yamuxFlagFIN   = 4
	yamuxFlagRST   = 8
)

// meter is the pipe as yamux reads it, for a pipe whose peer is not yet
// authorized. It follows yamux's framing in what it reads, and counts each
// data frame's payload against the stream it is for until the broker reads
// it from that stream, the stream is reset, or both ends have closed the
// stream; and against the Budget meanwhile.
type meter struct {
	net.Conn
	budget Budget

	// Parser state, used only by Read, which yamux calls from one goroutine.
	hdr     [yamuxHeaderLen]byte
	hdrN    int
	payload uint32           // payload bytes of the current data frame still to come
	target  *meteredStream   // the stream they count against; nil for none
	touched []*meteredStream // the streams this read charged, for Read

	// stopped is set once the pipe is authorized, or the budget refused:
	// from then on nothing is counted. Read and consumed check it first,
	// so an authorized pipe's reads take no lock.
	stopped atomic.Bool

	mu      sync.Mutex
	streams map[uint32]*meteredStream
	// unaccepted are the streams yamux holds awaiting accept, in the order
	// their SYNs arrived (see accepted); backlog is how many it holds.
	unaccepted []*meteredStream
	backlog    int
	// outstanding is what the meter has reserved and not released.
	outstanding int64
}

type meteredStream struct {
	id uint32
	// held is what the stream holds that the meter has reserved; pending is
	// what the read being counted adds, not yet reserved. Only held is
	// released by a read from the stream or by a close.
	held        int64
	pending     int64
	accepted    bool
	localClosed bool
	peerClosed  bool
}

// newMeter meters pipe, as read by a yamux session whose accept backlog is
// backlog.
func newMeter(pipe net.Conn, b Budget, backlog int) *meter {
	return &meter{Conn: pipe, budget: b, backlog: backlog, streams: map[uint32]*meteredStream{}}
}

// Read reads from the pipe and reserves what it read for the streams it is
// for, then releases what streams reset or closed at both ends held -- this
// read's bytes among them, when a stream's last data and its close arrive
// together. A refused reservation fails the read, which ends the yamux
// session, and returns everything the meter reserved.
func (m *meter) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	if n == 0 || m.stopped.Load() {
		return n, err
	}
	m.mu.Lock()
	if m.stopped.Load() {
		m.mu.Unlock()
		return n, err
	}
	m.touched = m.touched[:0]
	charge, release, perr := m.parse(p[:n])
	m.mu.Unlock()
	if perr != nil {
		m.abandon()
		return 0, perr
	}
	if charge > 0 {
		if rerr := m.budget.Reserve(int(charge)); rerr != nil {
			m.abandon()
			return 0, rerr
		}
	}
	// Reserved: the read's charges now count as held, except for a stream
	// closed at both ends meanwhile, whose share is released at once.
	m.mu.Lock()
	for _, st := range m.touched {
		if st.pending == 0 {
			continue
		}
		if m.streams[st.id] == st {
			st.held += st.pending
		} else {
			release += st.pending
		}
		st.pending = 0
	}
	m.outstanding += charge - release
	m.mu.Unlock()
	if release > 0 {
		m.budget.Release(int(release))
	}
	return n, err
}

// abandon stops the counting and returns everything the meter reserved: the
// pipe is about to close.
func (m *meter) abandon() {
	m.mu.Lock()
	out := m.outstanding
	m.outstanding = 0
	m.stopped.Store(true)
	m.streams = nil
	m.unaccepted = nil
	m.mu.Unlock()
	if out > 0 {
		m.budget.Release(int(out))
	}
}

// parse follows the framing through b, returning the payload bytes to
// reserve, which it adds to their streams' pending, and the bytes of streams
// reset or closed by both ends, to release once the charge is reserved. The
// caller holds m.mu.
func (m *meter) parse(b []byte) (charge, release int64, err error) {
	for len(b) > 0 {
		if m.payload > 0 {
			k := min(uint32(len(b)), m.payload)
			if m.target != nil {
				if m.target.pending == 0 {
					m.touched = append(m.touched, m.target)
				}
				m.target.pending += int64(k)
				charge += int64(k)
			}
			m.payload -= k
			b = b[k:]
			continue
		}
		k := copy(m.hdr[m.hdrN:], b)
		m.hdrN += k
		b = b[k:]
		if m.hdrN < yamuxHeaderLen {
			break
		}
		m.hdrN = 0
		typ := m.hdr[1]
		flags := binary.BigEndian.Uint16(m.hdr[2:4])
		id := binary.BigEndian.Uint32(m.hdr[4:8])
		length := binary.BigEndian.Uint32(m.hdr[8:12])
		s := m.streams[id]
		// Stream 0 is the session's own: a ping carries SYN on it. A stream
		// opened while yamux's accept backlog is full is reset by yamux,
		// which discards what is sent on it: it is not tracked.
		if s == nil && flags&yamuxFlagSYN != 0 && id != 0 && len(m.unaccepted) < m.backlog {
			if len(m.streams) >= maxMeteredStreams {
				return charge, release, errTooManyStreams
			}
			s = &meteredStream{id: id}
			m.streams[id] = s
			m.unaccepted = append(m.unaccepted, s)
		}
		m.target = nil
		if typ == yamuxTypeData {
			m.payload, m.target = length, s
		}
		if s == nil {
			continue
		}
		switch {
		case flags&yamuxFlagRST != 0:
			// yamux drops the stream and what it buffered.
			release += m.forget(id, s) + s.pending
			s.pending = 0
			m.target = nil
		case flags&yamuxFlagFIN != 0:
			s.peerClosed = true
			if s.localClosed {
				// Closed at both ends: yamux drops the stream, and with it
				// whatever it holds once the broker stops reading.
				release += m.forget(id, s) + s.pending
				s.pending = 0
				m.target = nil
			}
		}
	}
	return charge, release, nil
}

// accepted notes that the listener accepted stream id from yamux. yamux
// queues the streams it accepts in the order their SYNs arrive, and resets
// a stream whose SYN finds its accept backlog full, dropping it and
// discarding what is sent on it. So a stream awaiting accept whose SYN came
// before id's was reset: the meter forgets it, releasing what it counted,
// and counts nothing sent on it after. Streams the meter's own count of the
// backlog took as reset are never tracked at all; one yamux accepted after
// all, the listener having taken another meanwhile, is accepted untracked.
func (m *meter) accepted(id uint32) {
	if m.stopped.Load() {
		return
	}
	m.mu.Lock()
	if m.stopped.Load() {
		m.mu.Unlock()
		return
	}
	at := -1
	for i, q := range m.unaccepted {
		if q.id == id {
			at = i
			break
		}
	}
	if at < 0 {
		m.mu.Unlock()
		return
	}
	var release int64
	for i, q := range m.unaccepted[:at+1] {
		m.unaccepted[i] = nil
		switch {
		case m.streams[q.id] != q:
			// Forgotten meanwhile: closed at both ends, or reset.
		case i == at:
			q.accepted = true
		default:
			release += m.forget(q.id, q)
		}
	}
	m.unaccepted = m.unaccepted[at+1:]
	m.outstanding -= release
	m.mu.Unlock()
	if release > 0 {
		m.budget.Release(int(release))
	}
}

// forget stops tracking a stream, returning what it held. The caller holds
// m.mu.
func (m *meter) forget(id uint32, s *meteredStream) int64 {
	delete(m.streams, id)
	held := s.held
	s.held = 0
	return held
}

// consumed releases n bytes the broker read (or drained) from stream id.
func (m *meter) consumed(id uint32, n int) {
	if n <= 0 {
		return
	}
	if m.stopped.Load() {
		return
	}
	m.mu.Lock()
	s := m.streams[id]
	if m.stopped.Load() || s == nil {
		m.mu.Unlock()
		return
	}
	k := min(int64(n), s.held)
	s.held -= k
	m.outstanding -= k
	m.mu.Unlock()
	if k > 0 {
		m.budget.Release(int(k))
	}
}

// closedLocally notes that the broker closed stream id. Once its peer has
// closed it too, yamux drops what it still holds.
func (m *meter) closedLocally(id uint32) {
	if m.stopped.Load() {
		return
	}
	m.mu.Lock()
	s := m.streams[id]
	if m.stopped.Load() || s == nil {
		m.mu.Unlock()
		return
	}
	s.localClosed = true
	var release int64
	if s.peerClosed {
		release = m.forget(id, s)
		m.outstanding -= release
	}
	m.mu.Unlock()
	if release > 0 {
		m.budget.Release(int(release))
	}
}

// stop ends the counting: the pipe is authorized. What was reserved is the
// Budget's to return.
func (m *meter) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped.Store(true)
	m.streams = nil
	m.unaccepted = nil
}

// held is what the meter counts against the budget now, for tests.
func (m *meter) held() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, s := range m.streams {
		n += s.held
	}
	return n
}
