package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
	"github.com/bbockelm/golang-ccb/transport/wtcarrier"
)

// serveWebTransport serves the WebTransport carrier beside the listener at
// tcp, which serves ref. Its pipes come out of that listener, whose admission
// a is. A failure leaves the TCP carriers serving: clients fall back to them.
func (s *Server) serveWebTransport(ref carrierRef, tcp net.Addr, a wscarrier.Admission) {
	fail := func(err error) {
		s.log.Error("the WebTransport carrier is not being served; its clients will use the WebSocket",
			"carrier", ref.describe(), "error", err)
	}
	if !ref.tls {
		fail(errors.New("it needs a wss:// or https:// CarrierListen"))
		return
	}
	sock := s.cfg.CarrierWebTransportConn
	if sock == nil {
		var err error
		if sock, err = net.ListenPacket("udp", tcp.String()); err != nil {
			fail(err)
			return
		}
	}
	srv, err := wtcarrier.Serve(wtcarrier.ServeConfig{Conn: sock, TLS: s.cfg.CarrierTLS, Admission: a,
		MaxStreams: s.cfg.CarrierWebTransportMaxStreams, Logger: s.log})
	if err != nil {
		fail(err)
		return
	}
	s.webTransport.Store(srv)
	s.log.Info("CCB carrier listener also serves WebTransport", "carrier", ref.describe(), "udp", sock.LocalAddr().String())
}

// A WebTransport carrier that has fallen back asks now and then whether UDP
// reaches the broker again: first after wtRetryMin, then at twice the interval
// each time, up to wtRetryMax. A session that then fails before it is
// wtSettled old does not start the intervals again.
const (
	wtRetryMin = 5 * time.Minute
	wtRetryMax = time.Hour
	wtSettled  = 10 * time.Minute
)

// webTransportSource gives a wts:// carrier its pipes: WebTransport sessions,
// or, where UDP does not get through, pipes of the carrier it falls back to.
//
// It tries one thing at a time, since a WebSocket opened and then not used
// would count against this node at the broker. Once it has fallen back, it
// asks on its own with a bare QUIC handshake whether UDP works again. If it
// does, the next flow opens a WebTransport session, and the pipe in use until
// then goes on with the flows it has (carrierClient.returnToWebTransport).
type webTransportSource struct {
	c     *carrierClient
	label string
	dial  carrier.DialFunc // a WebTransport session
	reach func(ctx context.Context) error
	next  carrier.PipeSource // nil: no fallback

	mu sync.Mutex
	// fellBack is why WebTransport is not in use, nil while it is; since is
	// when the present state began.
	fellBack error
	since    time.Time
	reached  bool          // UDP has been seen to work again
	asking   bool          // askAgain is running
	changed  chan struct{} // see wake
	interval time.Duration
	falls    int64 // times it fell back
	closed   bool
}

func (c *carrierClient) newWebTransportSource(label string, only bool) *webTransportSource {
	w := &webTransportSource{
		c:       c,
		label:   label,
		changed: make(chan struct{}, 1),
		dial: func(ctx context.Context) (net.Conn, error) {
			p, err := wtcarrier.Dial(ctx, c.wtDialConfig())
			if err != nil {
				return nil, err // not a nil *Pipe in a net.Conn
			}
			return p, nil
		},
		reach: func(ctx context.Context) error { return wtcarrier.Reach(ctx, c.wtDialConfig()) },
	}
	if !only {
		w.next = c.webSocketSource(label)
	}
	return w
}

// wtDialConfig is the WebTransport dial parameters for this carrier.
func (c *carrierClient) wtDialConfig() wtcarrier.DialConfig {
	ws := c.wsDialConfig()
	ws.URL = c.ref.url
	return wtcarrier.DialConfig{DialConfig: ws, Keepalive: c.keepalive, MaxStreams: c.maxStreams}
}

// Pipe opens a WebTransport session, or a pipe of the carrier it falls back to.
func (w *webTransportSource) Pipe(ctx context.Context) (net.Conn, error) {
	w.mu.Lock()
	closed, try := w.closed, w.fellBack == nil || w.reached
	w.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	var err error
	if try || w.next == nil {
		var p net.Conn
		if p, err = w.dial(ctx); err == nil {
			w.up()
			return p, nil
		}
		if w.next == nil || !wtcarrier.FallBack(err) || ctx.Err() != nil {
			return nil, err
		}
	}
	p, nextErr := w.next.Pipe(ctx)
	if nextErr != nil {
		if err != nil {
			// Neither works, which says nothing about UDP: WebTransport is
			// tried first again.
			return nil, fmt.Errorf("%w; the WebSocket it falls back to failed too: %w", err, nextErr)
		}
		return nil, nextErr
	}
	if err != nil {
		w.down(err)
	}
	return p, nil
}

func (w *webTransportSource) Describe() string { return w.label }

func (w *webTransportSource) Close() error {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	if w.next != nil {
		return w.next.Close()
	}
	return nil
}

// up notes that a WebTransport session was opened.
func (w *webTransportSource) up() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.fellBack, w.reached, w.since = nil, false, time.Now()
	w.wake()
}

// wake has askAgain look at the state again instead of waiting out its time.
func (w *webTransportSource) wake() {
	select {
	case w.changed <- struct{}{}:
	default:
	}
}

// down notes that WebTransport does not work now, and why.
func (w *webTransportSource) down(why error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if w.fellBack == nil {
		if !w.since.IsZero() && now.Sub(w.since) >= wtSettled {
			w.interval = 0
		}
		w.since = now
		w.falls++
	}
	w.fellBack, w.reached = why, false
	w.interval = min(max(2*w.interval, wtRetryMin), wtRetryMax)
	w.c.log.Warn("the WebTransport carrier does not get through; carrying the tunnel over the WebSocket instead (CCB_CARRIER_FALLBACK)",
		"carrier", w.label, "reason", why, "retry_after", w.interval)
	if !w.asking && !w.closed {
		w.asking = true
		go w.askAgain()
		return
	}
	w.wake()
}

// askAgain asks, until a WebTransport session is open again or the carrier
// closes, whether UDP reaches the broker. It goes on asking once it does,
// since it may be long before a flow makes use of the answer.
func (w *webTransportSource) askAgain() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-w.c.closed:
			cancel()
		case <-ctx.Done():
		}
	}()
	for {
		w.mu.Lock()
		if w.fellBack == nil || w.closed {
			w.asking = false
			w.mu.Unlock()
			return
		}
		// Spread by a fifth either way, so that a site's nodes do not ask
		// together.
		wait := w.interval - w.interval/5 + rand.N(2*w.interval/5)
		w.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-w.changed:
			t.Stop()
			continue
		case <-ctx.Done():
			t.Stop()
			w.mu.Lock()
			w.asking = false
			w.mu.Unlock()
			return
		}
		err := w.reach(ctx)
		w.mu.Lock()
		if w.fellBack != nil {
			was := w.reached
			w.reached = err == nil
			switch {
			case err != nil:
				w.interval = min(2*w.interval, wtRetryMax)
				w.c.log.Debug("UDP does not reach the broker yet", "carrier", w.label, "reason", err, "retry_after", w.interval)
			case !was:
				w.c.log.Info("UDP reaches the broker again; the next connection will use WebTransport", "carrier", w.label)
			}
		}
		w.mu.Unlock()
	}
}

// canReturn reports whether this carrier has fallen back, and UDP works again.
func (w *webTransportSource) canReturn() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.fellBack != nil && w.reached && !w.closed
}

// lost is told of a pipe that has closed. One that its path failed means a
// fallback; one that the broker closed, or that was not WebTransport, does not.
func (w *webTransportSource) lost(pipe net.Conn) {
	p, ok := pipe.(*wtcarrier.Pipe)
	if !ok || w.next == nil {
		return
	}
	if err := p.PathFailed(); err != nil {
		w.down(err)
	}
}

// route says which carrier is in use, for the session log.
func (w *webTransportSource) route() string {
	_, reason, _, _ := w.state()
	if reason == "" {
		return ", over WebTransport"
	}
	how := "the WebSocket"
	if fs, ok := w.next.(*fallbackSource); ok && fs.fallenBack() {
		how = "HTTPS requests"
	}
	return ", over " + how + " (WebTransport fallback)"
}

// state is which transport new pipes use, since when, why it is not
// WebTransport, and how often it fell back.
func (w *webTransportSource) state() (transport, reason string, since time.Time, falls int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fellBack == nil {
		return "webtransport", "", w.since, w.falls
	}
	transport = "websocket"
	if fs, ok := w.next.(*fallbackSource); ok && fs.fallenBack() {
		transport = "https"
	}
	return transport, w.fellBack.Error(), w.since, w.falls
}

// returnToWebTransport opens a WebTransport session for new flows while old,
// the session of the carrier it fell back to, goes on with the flows it has,
// the registration among them: a registration's contact names its session, so
// moving it would break every contact handed out. It returns the session to
// use, which is old when the attempt fails or another caller is making one.
func (c *carrierClient) returnToWebTransport(ctx context.Context, old *carrier.MuxDialer) *carrier.MuxDialer {
	if wait, _ := c.pacingWait(); wait > 0 {
		return old
	}
	c.establishingOnce.Do(func() { c.establishing = make(chan struct{}, 1) })
	select {
	case c.establishing <- struct{}{}:
	default:
		return old
	}
	defer func() { <-c.establishing }()
	if !c.wt.canReturn() {
		// Another caller was first.
		if md, _ := c.liveSession(); md != nil {
			return md
		}
		return old
	}
	pipe, err := c.wt.dial(ctx)
	if err != nil {
		if d := maxBrokerRetryAfter(err); d > 0 {
			c.notePacing(time.Now().Add(d))
		} else if ctx.Err() == nil {
			c.wt.down(err)
		}
		return old
	}
	md, err := carrier.NewMuxDialerKeepalive(pipe, c.keepalive)
	if err != nil {
		_ = pipe.Close()
		return old
	}
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		_ = md.Close()
		return old
	}
	c.md, c.lastPipe = md, pipe
	c.mu.Unlock()
	c.wt.up()
	c.log.Info("carrier session established; connections in use stay on the one before it", "carrier", c.describe(),
		"route", c.route(), "staying", old.NumStreams())
	go c.retire(old)
	return md
}

// retireEvery is how often a session that takes no new flows is looked at.
// What the last of its flows wrote has that long to arrive before the session
// is closed.
const retireEvery = 10 * time.Second

// retire closes md once it carries nothing, or when the carrier closes.
func (c *carrierClient) retire(md *carrier.MuxDialer) {
	defer func() { _ = md.Close() }()
	tick := time.NewTicker(retireEvery)
	defer tick.Stop()
	empty := false
	for {
		select {
		case <-c.closed:
			return
		case <-tick.C:
		}
		if md.Closed() {
			return
		}
		was := empty
		if empty = md.NumStreams() == 0; was && empty {
			c.log.Info("closing the carrier session that WebTransport replaced: its last connection has ended",
				"carrier", c.describe())
			return
		}
	}
}

// publishWebTransport publishes what the WebTransport carrier is doing: at a
// broker that serves it, the sessions open, and at one that dials it, which
// transport it uses and why.
func (s *Server) publishWebTransport(ad *classad.ClassAd) {
	if srv := s.webTransport.Load(); srv != nil {
		ad.InsertAttr("CCBWebTransportSessions", int64(srv.Sessions()))
	}
	var list []*classad.ClassAd
	for _, c := range s.hopCarriers {
		if c.wt == nil {
			continue
		}
		transport, reason, since, falls := c.wt.state()
		e := classad.New()
		e.InsertAttrString("Address", PublishableAddress(c.ref.url))
		e.InsertAttrString("Transport", transport)
		if !since.IsZero() {
			e.InsertAttr("TransportSince", since.Unix())
		}
		if reason != "" {
			e.InsertAttrString("FallbackReason", reason)
		}
		e.InsertAttr("Fallbacks", falls)
		list = append(list, e)
	}
	if len(list) > 0 {
		classad.InsertAttrList(ad, "CCBWebTransportCarriers", list)
	}
}
