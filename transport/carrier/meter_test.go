package carrier

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bbockelm/golang-ccb/transport/carrier/internal/yamux"
)

// fakeBudget is a Budget with an optional limit that records what it holds.
type fakeBudget struct {
	t     *testing.T
	limit int64

	mu       sync.Mutex
	held     int64
	reserved int64
	refused  int
}

var errBudget = errors.New("budget refused")

func (b *fakeBudget) Reserve(n int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit > 0 && b.held+int64(n) > b.limit {
		b.refused++
		return errBudget
	}
	b.held += int64(n)
	b.reserved += int64(n)
	return nil
}

func (b *fakeBudget) Release(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held -= int64(n)
	if b.held < 0 {
		b.t.Errorf("released %d bytes more than were reserved", -b.held)
	}
}

func (b *fakeBudget) state() (held, reserved int64, refused int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.held, b.reserved, b.refused
}

func (b *fakeBudget) heldIs(n int64) func() bool {
	return func() bool { h, _, _ := b.state(); return h == n }
}

// meteredBroker is a broker whose pipes not yet authorized are counted
// against one fakeBudget.
func meteredBroker(t *testing.T, fb *fakeBudget, opts ...MuxOption) (*firstBytesBroker, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	opts = append(opts, WithPreAuthBudget(func(net.Conn) Budget { calls.Add(1); return fb }))
	return newFirstBytesBroker(t, false, false, opts...), &calls
}

// What a peer sends on a stream of a pipe not yet authorized counts until
// the broker reads it, and what is left when both ends have closed the
// stream stops counting.
func TestMeterCountsUnreadStreamData(t *testing.T) {
	fb := &fakeBudget{t: t}
	b, _ := meteredBroker(t, fb)
	d, _ := b.dial(t)
	b.timers.await(t)
	client, srv := b.stream(t, d)
	if n := srv.(*pipeConn).state.meter.queued(); n != 0 {
		t.Fatalf("the listener accepted the stream and the meter still awaits %d", n)
	}
	if _, err := client.Write(make([]byte, 100<<10)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "100 KiB unread to count", fb.heldIs(100<<10))
	if _, err := io.ReadFull(srv, make([]byte, 40<<10)); err != nil {
		t.Fatal(err)
	}
	if h, _, _ := fb.state(); h != 60<<10 {
		t.Fatalf("after reading 40 KiB, %d bytes count, want %d", h, 60<<10)
	}
	_ = srv.Close()
	if h, _, _ := fb.state(); h != 60<<10 {
		t.Fatalf("closed by the broker only, %d bytes count, want the %d yamux still holds", h, 60<<10)
	}
	_ = client.Close()
	waitFor(t, "a stream closed at both ends to stop counting", fb.heldIs(0))
}

// A stream refused over the cap counts what its peer sends until it is
// drained.
func TestMeterCountsRefusedStreamUntilDrained(t *testing.T) {
	fb := &fakeBudget{t: t}
	b, _ := meteredBroker(t, fb, WithUnauthorizedStreams(1))
	d, _ := b.dial(t)
	b.timers.await(t)
	b.stream(t, d)
	st, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Write(make([]byte, 32<<10)); err != nil {
		t.Fatal(err)
	}
	// Still open at its peer's end, so only the drain can release it.
	waitFor(t, "the refused stream's data to be counted and drained", func() bool {
		held, reserved, _ := fb.state()
		return held == 0 && reserved >= 32<<10
	})
	if n := b.overrun.Load(); n != 0 {
		t.Fatalf("Overrun ran %d times", n)
	}
}

// A refusal from the budget closes the pipe.
func TestMeterRefusalClosesPipe(t *testing.T) {
	fb := &fakeBudget{t: t, limit: 64 << 10}
	b, _ := meteredBroker(t, fb)
	d, pipe := b.dial(t)
	b.timers.await(t)
	client, _ := b.stream(t, d)
	go func() { _, _ = client.Write(make([]byte, 200<<10)) }()
	waitFor(t, "the pipe over its budget to close", pipe.(*trackedPipe).closed.Load)
	if _, _, refused := fb.state(); refused == 0 {
		t.Fatal("the pipe closed without its budget refusing anything")
	}
	if h, _, _ := fb.state(); h != 0 {
		t.Fatalf("%d bytes still reserved after the refusal ended the pipe", h)
	}
}

// Authorizing the pipe ends the counting: what arrives after is not
// reserved, and reading what arrived before releases nothing more.
func TestMeterStopsAtAuthorization(t *testing.T) {
	fb := &fakeBudget{t: t}
	b, _ := meteredBroker(t, fb)
	d, _ := b.dial(t)
	b.timers.await(t)
	client, srv := b.stream(t, d)
	if _, err := client.Write(make([]byte, 10<<10)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "10 KiB to count", fb.heldIs(10<<10))
	AuthorizePipe(srv)
	if _, err := client.Write(make([]byte, 50<<10)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(srv, make([]byte, 60<<10)); err != nil {
		t.Fatal(err)
	}
	if held, reserved, _ := fb.state(); held != 10<<10 || reserved != 10<<10 {
		t.Fatalf("after authorization: %d held, %d reserved; want both %d (counting stopped)", held, reserved, 10<<10)
	}
	if m := srv.(*pipeConn).state.meter; m.held() != 0 {
		t.Fatalf("the stopped meter still tracks %d bytes", m.held())
	}
}

// Only a pipe whose peer must still be authorized is counted.
func TestMeterScope(t *testing.T) {
	fb := &fakeBudget{t: t}
	var calls atomic.Int32
	b := newFirstBytesBroker(t, true, false, WithPreAuthBudget(func(net.Conn) Budget { calls.Add(1); return fb }))
	d, _ := b.dial(t)
	client, srv := b.stream(t, d)
	if _, err := client.Write(make([]byte, 8<<10)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(srv, make([]byte, 8<<10)); err != nil {
		t.Fatal(err)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("the budget was asked for %d pipes authorized on arrival", n)
	}
	if srv.(*pipeConn).state.meter != nil {
		t.Fatal("a pipe authorized on arrival is metered")
	}
}

// chunkConn is a net.Conn whose reads return at most chunk bytes of r.
type chunkConn struct {
	net.Conn
	r     io.Reader
	chunk int
}

func (c *chunkConn) Read(p []byte) (int, error) {
	if len(p) > c.chunk {
		p = p[:c.chunk]
	}
	return c.r.Read(p)
}

func yamuxFrame(typ byte, flags uint16, id, length uint32, payload []byte) []byte {
	h := make([]byte, yamuxHeaderLen)
	h[1] = typ
	binary.BigEndian.PutUint16(h[2:4], flags)
	binary.BigEndian.PutUint32(h[4:8], id)
	binary.BigEndian.PutUint32(h[8:12], length)
	return append(h, payload...)
}

// The meter follows yamux's framing however reads split it: a data frame's
// payload counts against a stream opened with SYN, a window update or ping
// carries no payload, data for a stream never opened is not counted, a
// reset releases the stream, and a FIN releases it once the broker has
// closed it too.
func TestMeterParsesFraming(t *testing.T) {
	const typeWindowUpdate, typePing = 1, 2
	var wire bytes.Buffer
	wire.Write(yamuxFrame(typeWindowUpdate, yamuxFlagSYN, 1, 256<<10, nil))
	wire.Write(yamuxFrame(yamuxTypeData, 0, 1, 1000, make([]byte, 1000)))
	wire.Write(yamuxFrame(typePing, 0, 0, 7, nil))            // a ping's length is its value
	wire.Write(yamuxFrame(typePing, yamuxFlagSYN, 0, 8, nil)) // a ping request opens nothing
	wire.Write(yamuxFrame(yamuxTypeData, 0, 9, 500, make([]byte, 500)))
	wire.Write(yamuxFrame(yamuxTypeData, yamuxFlagSYN, 3, 300, make([]byte, 300)))
	for _, chunk := range []int{1, 5, 13, 4096} {
		fb := &fakeBudget{t: t}
		m := newMeter(&chunkConn{r: bytes.NewReader(wire.Bytes()), chunk: chunk}, fb, 256)
		if _, err := io.Copy(io.Discard, m); err != nil {
			t.Fatalf("chunk %d: %v", chunk, err)
		}
		if _, ok := m.streams[0]; ok {
			t.Fatalf("chunk %d: a ping on stream 0 is tracked as a stream", chunk)
		}
		if h, _, _ := fb.state(); h != 1300 {
			t.Fatalf("chunk %d: %d bytes held, want 1300 (streams 1 and 3, not 9)", chunk, h)
		}
		m.consumed(1, 400)
		if h, _, _ := fb.state(); h != 900 {
			t.Fatalf("chunk %d: %d held after reading 400, want 900", chunk, h)
		}
		m.closedLocally(1)
		if h, _, _ := fb.state(); h != 900 {
			t.Fatalf("chunk %d: %d held after a close at one end, want 900", chunk, h)
		}
		m.Conn = &chunkConn{r: bytes.NewReader(append(
			yamuxFrame(typeWindowUpdate, yamuxFlagFIN, 1, 0, nil),
			yamuxFrame(typeWindowUpdate, yamuxFlagRST, 3, 0, nil)...)), chunk: chunk}
		if _, err := io.Copy(io.Discard, m); err != nil {
			t.Fatal(err)
		}
		if h, _, _ := fb.state(); h != 0 {
			t.Fatalf("chunk %d: %d held after FIN on a closed stream and RST, want 0", chunk, h)
		}
	}
}

// A peer that keeps more streams open than the meter tracks has its pipe
// closed.
func TestMeterBoundsStreams(t *testing.T) {
	m := newMeter(nil, &fakeBudget{t: t}, 256)
	var err error
	for id := uint32(1); err == nil && id <= uint32(4*maxMeteredStreams); id += 2 {
		m.Conn = &chunkConn{r: bytes.NewReader(yamuxFrame(1, yamuxFlagSYN, id, 0, nil)), chunk: 4096}
		_, err = io.Copy(io.Discard, m)
		m.accepted(id) // accepted, and never closed
	}
	if !errors.Is(err, errTooManyStreams) {
		t.Fatalf("keeping streams open: %v, want errTooManyStreams", err)
	}
	if n := m.tracked(); n != 0 {
		t.Fatalf("the meter still tracks %d streams after giving up", n)
	}
}

// A read that carries a stream's last data frame and its FIN, after the
// broker closed the stream, reserves the frame before it releases it: the
// budget never gives back more than it was given, and nothing stays counted.
func TestMeterDataAndFINInOneRead(t *testing.T) {
	const typeWindowUpdate = 1
	fb := &fakeBudget{t: t}
	var wire bytes.Buffer
	wire.Write(yamuxFrame(typeWindowUpdate, yamuxFlagSYN, 1, 0, nil))
	wire.Write(yamuxFrame(yamuxTypeData, 0, 1, 500, make([]byte, 500)))
	m := newMeter(&chunkConn{r: &wire, chunk: 4096}, fb, 256)
	if _, err := io.Copy(io.Discard, m); err != nil {
		t.Fatal(err)
	}
	m.closedLocally(1) // the broker closed the stream
	wire.Reset()
	wire.Write(yamuxFrame(yamuxTypeData, 0, 1, 1000, make([]byte, 1000)))
	wire.Write(yamuxFrame(typeWindowUpdate, yamuxFlagFIN, 1, 0, nil))
	m.Conn = &chunkConn{r: &wire, chunk: 4096} // both frames in one read
	if _, err := io.Copy(io.Discard, m); err != nil {
		t.Fatal(err)
	}
	if h, reserved, _ := fb.state(); h != 0 || reserved != 1500 || m.held() != 0 {
		t.Fatalf("budget holds %d of %d reserved (meter tracks %d) after the stream closed at both ends, want 0 of 1500", h, reserved, m.held())
	}
}

// A refused reservation returns everything the meter reserved, and the
// meter counts nothing after.
func TestMeterRefusalReturnsEverything(t *testing.T) {
	fb := &fakeBudget{t: t, limit: 1000}
	var wire bytes.Buffer
	wire.Write(yamuxFrame(1, yamuxFlagSYN, 1, 0, nil))
	wire.Write(yamuxFrame(yamuxTypeData, 0, 1, 600, make([]byte, 600)))
	m := newMeter(&chunkConn{r: &wire, chunk: 4096}, fb, 256)
	if _, err := io.Copy(io.Discard, m); err != nil {
		t.Fatal(err)
	}
	m.Conn = &chunkConn{r: bytes.NewReader(yamuxFrame(yamuxTypeData, 0, 1, 600, make([]byte, 600))), chunk: 4096}
	if _, err := io.Copy(io.Discard, m); !errors.Is(err, errBudget) {
		t.Fatalf("reading past the budget: %v, want its refusal", err)
	}
	m.consumed(1, 600)
	if h, _, refused := fb.state(); h != 0 || refused != 1 {
		t.Fatalf("after the refusal the budget holds %d (refused %d), want 0 (1)", h, refused)
	}
}

// hookBudget is a strict budget that runs hook (once) at the start of a
// Reserve, after the meter has parsed the read and dropped its lock.
type hookBudget struct {
	t    *testing.T
	held int64
	hook func()
}

func (b *hookBudget) Reserve(n int) error {
	if h := b.hook; h != nil {
		b.hook = nil
		h()
	}
	b.held += int64(n)
	return nil
}

func (b *hookBudget) Release(n int) {
	b.held -= int64(n)
	if b.held < 0 {
		b.t.Errorf("released %d bytes more than were reserved", -b.held)
		b.held = 0
	}
}

// A stream's last data and FIN arrive in
// one read while the broker has not yet closed it; the broker closes it
// (pipeConn.Close -> closedLocally, another goroutine) between parse and
// Reserve. closedLocally forgets the stream and releases its held bytes --
// this read's, not yet reserved, among them.
func TestMeterCloseRacesReserve(t *testing.T) {
	const typeWindowUpdate = 1
	hb := &hookBudget{t: t}
	var wire bytes.Buffer
	wire.Write(yamuxFrame(typeWindowUpdate, yamuxFlagSYN, 1, 0, nil))
	m := newMeter(&chunkConn{r: &wire, chunk: 4096}, hb, 256)
	if _, err := io.Copy(io.Discard, m); err != nil {
		t.Fatal(err)
	}
	wire.Reset()
	wire.Write(yamuxFrame(yamuxTypeData, 0, 1, 1000, make([]byte, 1000)))
	wire.Write(yamuxFrame(typeWindowUpdate, yamuxFlagFIN, 1, 0, nil))
	m.Conn = &chunkConn{r: &wire, chunk: 4096}
	hb.hook = func() { m.closedLocally(1) } // the broker closes the stream now
	if _, err := io.Copy(io.Discard, m); err != nil {
		t.Fatal(err)
	}
	if hb.held != 0 {
		t.Errorf("budget holds %d after the stream closed at both ends, want 0", hb.held)
	}
}

// A burst of streams past the cap, held open, does not close a metered pipe:
// the listener drains as many refused streams as it lets, and yamux holds
// the rest in its backlog (a yamux client opens no more than that before the
// broker answers). Once the burst closes, nothing stays counted.
func TestMeterKeepsAPipeThroughARefusedBurst(t *testing.T) {
	fb := &fakeBudget{t: t}
	b, _ := meteredBroker(t, fb, WithUnauthorizedStreams(1))
	d, pipe := b.dial(t)
	b.timers.await(t)
	_, first := b.stream(t, d)
	m := first.(*pipeConn).state.meter
	var open []net.Conn
	for range maxRefusedDraining + 143 {
		st, err := d.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write(make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
		open = append(open, st)
	}
	waitFor(t, "the burst past what drains to wait in yamux's backlog", func() bool { return m.queued() == 143 })
	if n := m.tracked(); n > maxMeteredStreams {
		t.Fatalf("the meter tracks %d streams, over its bound", n)
	}
	for _, st := range open {
		_ = st.Close()
	}
	waitFor(t, "the burst to be drained and forgotten", func() bool { return m.tracked() == 1 && m.queued() == 0 })
	waitFor(t, "nothing of the burst to stay counted", fb.heldIs(0))
	if pipe.(*trackedPipe).closed.Load() {
		t.Fatal("a burst of refused streams closed the metered pipe")
	}
}

// queued is how many tracked streams await accept.
func (m *meter) queued() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.unaccepted)
}

// tracked is how many streams the meter tracks.
func (m *meter) tracked() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

// Streams yamux resets because its accept backlog is full stop counting once
// a stream opened after them is accepted: yamux queues accepted streams in
// the order their SYNs arrive, and discards what is sent on a reset one.
func TestMeterForgetsStreamsYamuxReset(t *testing.T) {
	fb := &fakeBudget{t: t}
	srvEnd, cliEnd := net.Pipe()
	t.Cleanup(func() { _ = srvEnd.Close(); _ = cliEnd.Close() })
	cfg := yamuxConfig(0)
	cfg.AcceptBacklog = 2
	m := newMeter(srvEnd, fb, cfg.AcceptBacklog)
	srv, err := yamux.Server(m, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	cli, err := yamux.Client(cliEnd, yamuxConfig(0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	open := func() *yamux.Stream {
		st, err := cli.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		// Reset streams may refuse the write; the frames that do go out
		// are what the meter must stop counting.
		_, _ = st.Write(make([]byte, 100))
		return st
	}
	for range 4 { // two fill the backlog; yamux resets two
		open()
	}
	accept := func() uint32 {
		raw, err := srv.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		m.accepted(raw.StreamID())
		return raw.StreamID()
	}
	accept()
	accept()
	open()
	if id := accept(); id != 9 {
		t.Fatalf("accepted stream %d after the backlog, want 9", id)
	}
	waitFor(t, "only the accepted streams' unread bytes to count", fb.heldIs(300))
	if n := m.tracked(); n != 3 {
		t.Fatalf("the meter tracks %d streams, want the 3 accepted", n)
	}
}

// The order rule in isolation: a tracked stream opened before the one
// accepted, and not accepted itself, is forgotten and what it held released;
// what is sent on it after is not counted.
func TestMeterAcceptedOrder(t *testing.T) {
	const typeWindowUpdate = 1
	fb := &fakeBudget{t: t}
	var wire bytes.Buffer
	for _, id := range []uint32{1, 3, 5, 7} {
		wire.Write(yamuxFrame(typeWindowUpdate, yamuxFlagSYN, id, 0, nil))
	}
	wire.Write(yamuxFrame(yamuxTypeData, 0, 1, 50, make([]byte, 50)))
	wire.Write(yamuxFrame(yamuxTypeData, 0, 3, 100, make([]byte, 100)))
	wire.Write(yamuxFrame(yamuxTypeData, 0, 5, 200, make([]byte, 200)))
	m := newMeter(&chunkConn{r: &wire, chunk: 4096}, fb, 256)
	if _, err := io.Copy(io.Discard, m); err != nil {
		t.Fatal(err)
	}
	m.accepted(99) // a stream the meter never saw opened: nothing to infer
	m.accepted(1)
	if h, _, _ := fb.state(); h != 350 {
		t.Fatalf("after the first stream was accepted %d held, want 350", h)
	}
	m.accepted(7)
	if h, _, _ := fb.state(); h != 50 {
		t.Fatalf("after stream 7 was accepted %d held, want 50: 3 and 5 were reset", h)
	}
	m.Conn = &chunkConn{r: bytes.NewReader(yamuxFrame(yamuxTypeData, 0, 3, 300, make([]byte, 300))), chunk: 4096}
	if _, err := io.Copy(io.Discard, m); err != nil {
		t.Fatal(err)
	}
	m.accepted(3)
	if h, _, _ := fb.state(); h != 50 || m.tracked() != 2 {
		t.Fatalf("%d held over %d streams, want 50 over 2", h, m.tracked())
	}
}

// A stream opened while yamux's backlog is full is reset by yamux: the meter
// does not track it, and counts nothing sent on it, even before any later
// stream is accepted.
func TestMeterSkipsStreamsPastBacklog(t *testing.T) {
	const typeWindowUpdate = 1
	fb := &fakeBudget{t: t}
	var wire bytes.Buffer
	for _, id := range []uint32{1, 3, 5} {
		wire.Write(yamuxFrame(typeWindowUpdate, yamuxFlagSYN, id, 0, nil))
	}
	wire.Write(yamuxFrame(yamuxTypeData, 0, 1, 50, make([]byte, 50)))
	wire.Write(yamuxFrame(yamuxTypeData, 0, 5, 200, make([]byte, 200)))
	m := newMeter(&chunkConn{r: &wire, chunk: 4096}, fb, 2)
	if _, err := io.Copy(io.Discard, m); err != nil {
		t.Fatal(err)
	}
	if h, _, _ := fb.state(); h != 50 || m.tracked() != 2 {
		t.Fatalf("%d held over %d streams, want 50 over 2: stream 5 found the backlog full", h, m.tracked())
	}
	m.accepted(1)
	m.Conn = &chunkConn{r: bytes.NewReader(yamuxFrame(typeWindowUpdate, yamuxFlagSYN, 7, 0, nil)), chunk: 4096}
	if _, err := io.Copy(io.Discard, m); err != nil {
		t.Fatal(err)
	}
	if m.tracked() != 3 {
		t.Fatalf("a stream opened once the backlog had room is not tracked (%d tracked)", m.tracked())
	}
}
