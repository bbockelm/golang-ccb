package ccbserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
	"github.com/bbockelm/golang-ccb/transport/wtcarrier"
)

// These run the inside broker's carrier against the outside broker's, both
// real and with the timeouts they have in use, on synctest's clock. UDP goes
// over a network in memory. A memPipe stands for the WebSocket with its yamux,
// which cannot be used here: it shares timers with the rest of the process.

type tunnelBubble struct {
	t        *testing.T
	net      *proxytest.UDPNet
	c        *carrierClient
	log      *logCatcher
	refuse   atomic.Bool   // the broker refuses sessions, for a minute
	accepted chan net.Conn // some of the flows, at the broker
	udp, ws  atomic.Int32
}

func inTunnelBubble(t *testing.T, f func(t *testing.T, b *tunnelBubble)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		b := &tunnelBubble{t: t, net: proxytest.NewUDPNet(), log: &logCatcher{}, accepted: make(chan net.Conn, 1)}
		serverTLS, clientTLS := proxytest.SelfSignedTLS(t)
		clientTLS.ServerName = "127.0.0.1"
		var adm wscarrier.Admission
		ln, err := wscarrier.Listen(wscarrier.ListenConfig{Inner: proxytest.NewNoTCP(), TLS: serverTLS, Verify: carrierTokenVerifier,
			Admit: func(string) (wscarrier.Ticket, error) {
				if b.refuse.Load() {
					return nil, retryIn(time.Minute)
				}
				return nil, nil
			},
			Mount: func(a wscarrier.Admission) http.Handler { adm = a; return http.NotFoundHandler() }})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := wtcarrier.Serve(wtcarrier.ServeConfig{Conn: b.net.Server(443), TLS: serverTLS, Admission: adm}); err != nil {
			t.Fatal(err)
		}
		webSockets := &pipeListener{pipes: make(chan net.Conn), NoTCP: proxytest.NewNoTCP()}
		for kind, inner := range map[string]net.Listener{"T": ln, "W": webSockets} {
			ml := carrier.NewMuxListener(inner)
			t.Cleanup(func() { _ = ml.Close(); _ = inner.Close() })
			go b.serve(ml, kind)
		}

		ref, _ := parseCarrierRef("wts://192.0.2.1/ccb/tunnel")
		c, err := newCarrierClient(ref, Config{CarrierClientTLS: clientTLS, CarrierToken: carrierToken, CarrierProxy: wscarrier.NoProxy},
			slog.New(b.log), &carrier.HumanGate{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.close)
		b.c = c
		cfg := c.wtDialConfig()
		cfg.ListenPacket = func(network string) (net.PacketConn, error) {
			b.udp.Add(1)
			return b.net.Client(network)
		}
		c.wt.dial = func(ctx context.Context) (net.Conn, error) {
			p, err := wtcarrier.Dial(ctx, cfg)
			if err != nil {
				return nil, err
			}
			return p, nil
		}
		c.wt.reach = func(ctx context.Context) error { return wtcarrier.Reach(ctx, cfg) }
		c.wt.next = carrier.Dialing("wss", func(ctx context.Context) (net.Conn, error) {
			b.ws.Add(1)
			near, far := newMemPipe()
			select {
			case webSockets.pipes <- far:
				return near, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		f(t, b)
	})
}

type retryIn time.Duration

func (e retryIn) Error() string             { return "not now" }
func (e retryIn) RetryAfter() time.Duration { return time.Duration(e) }

type pipeListener struct {
	*proxytest.NoTCP
	pipes chan net.Conn
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.pipes:
		return c, nil
	case <-l.Done():
		return nil, net.ErrClosed
	}
}

// memPipe is one end of a carrier pipe in memory, with streams of its own.
type memPipe struct {
	net.Conn               // only to be one
	in, out  chan net.Conn // streams the peer opened, and this end
	done     chan struct{}
	once     *sync.Once
	streams  atomic.Int32
}

func newMemPipe() (near, far *memPipe) {
	a, b, done, once := make(chan net.Conn), make(chan net.Conn), make(chan struct{}), new(sync.Once)
	return &memPipe{in: a, out: b, done: done, once: once}, &memPipe{in: b, out: a, done: done, once: once}
}

func (p *memPipe) AcceptStream(ctx context.Context) (carrier.Stream, error) {
	select {
	case c := <-p.in:
		return p.stream(c), nil
	case <-p.done:
	case <-ctx.Done():
	}
	return nil, net.ErrClosed
}

func (p *memPipe) OpenStream(ctx context.Context) (carrier.Stream, error) {
	near, far := net.Pipe()
	select {
	case p.out <- far:
		return p.stream(near), nil
	case <-p.done:
	case <-ctx.Done():
	}
	return nil, net.ErrClosed
}

func (p *memPipe) stream(c net.Conn) *memStream {
	p.streams.Add(1)
	return &memStream{Conn: c, closed: sync.OnceFunc(func() { p.streams.Add(-1) })}
}

func (p *memPipe) NumStreams() int       { return int(p.streams.Load()) }
func (p *memPipe) Done() <-chan struct{} { return p.done }
func (p *memPipe) Close() error          { p.once.Do(func() { close(p.done) }); return nil }
func (p *memPipe) RemoteAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 1} }

type memStream struct {
	net.Conn
	closed func()
}

func (s *memStream) CloseWrite() error { return nil }
func (s *memStream) StreamID() uint32  { return 0 }
func (s *memStream) Close() error      { s.closed(); return s.Conn.Close() }

// serve answers each flow with kind, and then with what it is sent.
func (b *tunnelBubble) serve(ml net.Listener, kind string) {
	for {
		c, err := ml.Accept()
		if err != nil {
			return
		}
		select {
		case b.accepted <- c:
		default:
		}
		go func() {
			defer func() { _ = c.Close() }()
			if _, err := io.WriteString(c, kind); err == nil {
				_, _ = io.Copy(c, c)
			}
		}()
	}
}

// flow opens a flow, and says what carried it: T, WebTransport, or W.
func (b *tunnelBubble) flow() (net.Conn, string) {
	b.t.Helper()
	c, err := b.c.dial(b.t.Context(), "")
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = c.Close() })
	kind := make([]byte, 1)
	if _, err := io.ReadFull(c, kind); err != nil {
		b.t.Fatal(err)
	}
	return c, string(kind)
}

func (b *tunnelBubble) echo(c net.Conn) {
	b.t.Helper()
	if _, err := io.WriteString(c, "ping"); err != nil {
		b.t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		b.t.Fatalf("%q, %v", got, err)
	}
}

func (b *tunnelBubble) waitFor(msg string, most time.Duration) {
	b.t.Helper()
	if !b.log.sawWithin(msg, most) {
		b.log.dump(b.t, "the inside broker")
		b.t.Fatalf("not logged within %s: %s", most, msg)
	}
}

// TestWebTransportTunnelWithoutUDP: with no UDP the first flow is late by one handshake's
// time and the others are not, however many there are. When UDP works again,
// new flows move to WebTransport, the one in use stays, and the WebSocket
// closes when it ends.
func TestWebTransportTunnelWithoutUDP(t *testing.T) {
	inTunnelBubble(t, func(t *testing.T, b *tunnelBubble) {
		b.net.Block()
		start := time.Now()
		var wg sync.WaitGroup
		for range 50 {
			wg.Go(func() {
				c, kind := b.flow()
				if kind != "W" {
					t.Errorf("carried by %s", kind)
				}
				_ = c.Close()
			})
		}
		wg.Wait()
		if d := time.Since(start); d != wtcarrier.DefaultHandshakeTimeout {
			t.Errorf("the first flows took %s", d)
		}
		start = time.Now()
		inUse, _ := b.flow()
		if d := time.Since(start); d > time.Second {
			t.Errorf("a later flow took %s", d)
		}
		if b.udp.Load() != 1 || b.ws.Load() != 1 || b.log.count(fellBackMsg) != 1 {
			t.Errorf("%d UDP attempts, %d WebSockets, %d times logged; want one each", b.udp.Load(), b.ws.Load(), b.log.count(fellBackMsg))
		}

		time.Sleep(3 * time.Hour)
		b.net.Unblock()
		b.waitFor(reachesMsg, wtRetryMax+wtRetryMax/5+time.Second)
		b.echo(inUse)
		if tr, reason, _, _ := b.c.wt.state(); tr != "websocket" || !strings.Contains(reason, "no answer over UDP") {
			t.Errorf("state %s, %q, with no flow to move", tr, reason)
		}
		moved, kind := b.flow()
		if kind != "T" {
			t.Errorf("a new flow was carried by %s", kind)
		}
		if tr, reason, _, falls := b.c.wt.state(); tr != "webtransport" || reason != "" || falls != 1 {
			t.Errorf("state %s, %q, %d", tr, reason, falls)
		}
		time.Sleep(3 * time.Hour)
		b.echo(inUse)
		const retired = "closing the carrier session that WebTransport replaced: its last connection has ended"
		if b.log.saw(retired) {
			t.Error("the WebSocket was closed under a flow")
		}
		_ = inUse.Close()
		b.waitFor(retired, 3*retireEvery)
		b.echo(moved)
		if b.ws.Load() != 1 {
			t.Errorf("%d WebSockets", b.ws.Load())
		}
	})
}

// TestWebTransportTunnelBreaks: UDP that stops, or that loses its large packets, under a
// session in use ends its flows with an error, and the next go over the
// WebSocket.
func TestWebTransportTunnelBreaks(t *testing.T) {
	for name, damage := range map[string]func(*proxytest.UDPNet){
		"nothing arrives":         (*proxytest.UDPNet).Block,
		"drops full-size packets": func(n *proxytest.UDPNet) { n.DropOver(1000) },
	} {
		t.Run(name, func(t *testing.T) {
			inTunnelBubble(t, func(t *testing.T, b *tunnelBubble) {
				c, kind := b.flow()
				if kind != "T" {
					t.Fatalf("carried by %s", kind)
				}
				time.Sleep(time.Hour)
				b.echo(c)
				damage(b.net)
				start := time.Now()
				if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
					t.Errorf("a flow on a broken path ended with %v", err)
				}
				if d := time.Since(start); d > 28*time.Second {
					t.Errorf("noticed after %s", d)
				}
				start = time.Now()
				if _, kind := b.flow(); kind != "W" {
					t.Errorf("after the break, carried by %s", kind)
				}
				if d := time.Since(start); d > wtcarrier.DefaultHandshakeTimeout {
					t.Errorf("back after %s", d)
				}
				if tr, reason, _, _ := b.c.wt.state(); tr != "websocket" || !strings.Contains(reason, name) {
					t.Errorf("state %s, %q", tr, reason)
				}
			})
		})
	}
}

// TestWebTransportTunnelRefused: a broker's refusal is waited out, and is not a reason to
// try the WebSocket.
func TestWebTransportTunnelRefused(t *testing.T) {
	inTunnelBubble(t, func(t *testing.T, b *tunnelBubble) {
		b.refuse.Store(true)
		start := time.Now()
		if _, err := b.c.dial(t.Context(), ""); err == nil {
			t.Fatal("not refused")
		}
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if _, kind := b.flow(); kind != "T" {
					t.Errorf("carried by %s", kind)
				}
			})
		}
		time.Sleep(30 * time.Second)
		b.refuse.Store(false)
		wg.Wait()
		if d := time.Since(start); d < time.Minute || d > 2*time.Minute {
			t.Errorf("asked again after %s, and was told a minute", d)
		}
		if b.udp.Load() != 2 || b.ws.Load() != 0 {
			t.Errorf("%d connections and %d WebSockets, want 2 and none", b.udp.Load(), b.ws.Load())
		}
	})
}

// TestWebTransportTunnelEnded: a flow opened while the broker's end of the session is
// being learned of gets a new session, and the path is not blamed.
func TestWebTransportTunnelEnded(t *testing.T) {
	inTunnelBubble(t, func(t *testing.T, b *tunnelBubble) {
		for range 20 {
			c, _ := b.flow()
			pipe, ok := carrier.PipeOf(<-b.accepted)
			if !ok {
				t.Fatal("no pipe")
			}
			_ = pipe.Close()
			if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
				t.Fatalf("a flow of a session that was ended read %v", err)
			}
			if _, kind := b.flow(); kind != "T" {
				t.Fatalf("carried by %s", kind)
			}
			<-b.accepted
		}
	})
}
