package wtcarrier

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// These run both ends, QUIC included, on synctest's clock over a network in
// memory: they use the timeouts a broker has, and take as long as they say
// however busy the machine is.

// bubble is a server, and what a client reaches it through.
type bubble struct {
	*testServer
	t   *testing.T
	net *proxytest.UDPNet
}

func inBubble(t *testing.T, lc wscarrier.ListenConfig, change func(*ServeConfig), f func(t *testing.T, b *bubble)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		n := proxytest.NewUDPNet()
		lc.Inner = proxytest.NewNoTCP()
		if change == nil {
			change = func(*ServeConfig) {}
		}
		f(t, &bubble{t: t, net: n, testServer: startServerOn(t, n.Server(443), lc, change)})
	})
}

func (b *bubble) client() DialConfig {
	cfg := b.testServer.client()
	cfg.HandshakeTimeout = 0
	cfg.ListenPacket = b.net.Client
	return cfg
}

// pair opens a pipe and an echoing stream over it.
func (b *bubble) pair() (client, server *Pipe, st carrier.Stream) {
	b.t.Helper()
	client, server = mustDial(b.t, b.client()), b.accept(b.t)
	st, err := client.OpenStream(b.t.Context())
	if err != nil {
		b.t.Fatal(err)
	}
	far, err := server.AcceptStream(b.t.Context())
	if err != nil {
		b.t.Fatal(err)
	}
	go func() { _, _ = io.Copy(far, far) }()
	b.echo(st)
	return client, server, st
}

func (b *bubble) echo(st carrier.Stream) {
	b.t.Helper()
	if _, err := io.WriteString(st, "x"); err != nil {
		b.t.Fatal(err)
	}
	if _, err := io.ReadFull(st, make([]byte, 1)); err != nil {
		b.t.Fatal(err)
	}
}

// within checks how long after start something came.
func within(t *testing.T, what string, start time.Time, least, most time.Duration) {
	t.Helper()
	if d := time.Since(start); d < least || d > most {
		t.Errorf("%s after %s, want %s to %s", what, d, least, most)
	}
}

// TestSilence: a path with no UDP costs a dial the handshake's time and no
// more.
func TestSilence(t *testing.T) {
	inBubble(t, wscarrier.ListenConfig{}, nil, func(t *testing.T, b *bubble) {
		b.net.Block()
		for name, try := range map[string]func() error{
			"Reach": func() error { return Reach(t.Context(), b.client()) },
			"Dial":  func() error { _, err := Dial(t.Context(), b.client()); return err },
		} {
			start := time.Now()
			err := try()
			var de *DialError
			if !errors.As(err, &de) || !de.Silent() || !FallBack(err) {
				t.Errorf("%s: got %v", name, err)
			}
			within(t, name+" gave up", start, DefaultHandshakeTimeout, DefaultHandshakeTimeout)
		}
	})
}

// TestSlowPath: a round trip of 600 ms is not silence.
func TestSlowPath(t *testing.T) {
	inBubble(t, wscarrier.ListenConfig{}, nil, func(t *testing.T, b *bubble) {
		b.net.Delay = 300 * time.Millisecond
		b.pair()
	})
}

// TestPathHealth breaks the path of a session, in use and idle.
func TestPathHealth(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(*proxytest.UDPNet)
		busy   bool
		within time.Duration
		want   string
	}{
		// Idle, the next question may be a keepalive away, and six are asked.
		{"large packets dropped", func(n *proxytest.UDPNet) { n.DropOver(1000) }, false, 28 * time.Second, "drops full-size packets"},
		{"large packets dropped, in use", func(n *proxytest.UDPNet) { n.DropOver(1000) }, true, 28 * time.Second, "drops full-size packets"},
		{"everything dropped", (*proxytest.UDPNet).Block, false, 28 * time.Second, "nothing arrives"},
		{"everything dropped, in use", (*proxytest.UDPNet).Block, true, 17 * time.Second, "nothing arrives"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inBubble(t, wscarrier.ListenConfig{}, nil, func(t *testing.T, b *bubble) {
				client, _, st := b.pair()
				time.Sleep(time.Hour)
				if client.PathFailed() != nil || client.sess.Context().Err() != nil {
					t.Fatalf("failed before it was broken: %v", client.PathFailed())
				}
				tc.damage(b.net)
				start := time.Now()
				var writer sync.WaitGroup
				defer writer.Wait()
				if tc.busy {
					writer.Go(func() {
						for {
							if _, err := io.WriteString(st, "x"); err != nil {
								return
							}
							time.Sleep(time.Second)
						}
					})
				}
				<-client.Done()
				within(t, "given up", start, 12*time.Second, tc.within)
				if err := client.PathFailed(); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("reason %v, want %q", err, tc.want)
				}
			})
		})
	}
}

// TestIdle: a session that carries nothing for a day stays up through a NAT
// that forgets a quiet client after 30 seconds, and the server can still open
// a stream over it.
func TestIdle(t *testing.T) {
	inBubble(t, wscarrier.ListenConfig{}, nil, func(t *testing.T, b *bubble) {
		b.net.NATIdle = 30 * time.Second
		client, server, _ := b.pair()
		time.Sleep(24*time.Hour + 7*time.Second)
		if client.PathFailed() != nil || client.sess.Context().Err() != nil {
			t.Fatalf("given up: %v", client.PathFailed())
		}
		start := time.Now()
		st, err := server.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = io.WriteString(st, "x") }()
		far, err := client.AcceptStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(far, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		within(t, "a stream from the server arrived", start, 0, 100*time.Millisecond)
	})
}

// TestServerForgets: a server drops a session whose client vanished.
func TestServerForgets(t *testing.T) {
	inBubble(t, wscarrier.ListenConfig{}, nil, func(t *testing.T, b *bubble) {
		_, server, _ := b.pair()
		b.net.Block()
		start := time.Now()
		<-server.Done()
		within(t, "the session ended", start, clientIdle-DefaultKeepalive, clientIdle+time.Second)
		synctest.Wait()
		_ = server.Close() // as the listener's owner does
		if b.wt.Sessions() != 0 || b.ws.Sessions() != 0 {
			t.Errorf("still counted: %d and %d", b.wt.Sessions(), b.ws.Sessions())
		}
	})
}

// TestBrokerRestart: a client of a broker that went without a word, and was
// started again with the same certificate and address, is told so at once, and
// does not take it for a broken path.
func TestBrokerRestart(t *testing.T) {
	inBubble(t, wscarrier.ListenConfig{}, nil, func(t *testing.T, b *bubble) {
		client, _, st := b.pair()
		_ = b.wt.cfg.Conn.Close() // nothing more is sent
		again, err := Serve(ServeConfig{Conn: b.net.Server(443), TLS: b.wt.cfg.TLS, Admission: b.wt.cfg.Admission})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = again.Close() }()
		start := time.Now()
		_, _ = io.WriteString(st, "anyone?")
		<-client.Done()
		within(t, "the old connection ended", start, 0, 5*time.Second)
		if err := client.PathFailed(); err != nil {
			t.Errorf("taken for a broken path: %v", err)
		}
		mustDial(t, b.client())
	})
}

// TestStreamLimit: a stream over the limit waits for another to end.
func TestStreamLimit(t *testing.T) {
	inBubble(t, wscarrier.ListenConfig{}, func(c *ServeConfig) { c.MaxStreams = 2 }, func(t *testing.T, b *bubble) {
		client, server := mustDial(t, b.client()), b.accept(t)
		var open []carrier.Stream
		for {
			short, cancel := context.WithTimeout(t.Context(), time.Minute)
			st, err := client.OpenStream(short)
			cancel()
			if err != nil {
				if !strings.Contains(err.Error(), "no more streams") {
					t.Fatal(err)
				}
				break
			}
			open = append(open, st)
			if len(open) > 2+extraStreams {
				t.Fatal("the limit does not hold")
			}
		}
		if len(open) < 2 {
			t.Fatalf("only %d streams opened", len(open))
		}
		got := make(chan error, 1)
		go func() {
			_, err := client.OpenStream(t.Context())
			got <- err
		}()
		synctest.Wait()
		_ = open[0].Close()
		st, err := server.AcceptStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Close()
		if err := <-got; err != nil {
			t.Errorf("a stream was not opened once another had ended: %v", err)
		}
	})
}

// TestSessionless: a connection without a session is closed in time, and
// there may be only so many.
func TestSessionless(t *testing.T) {
	fewest := func(c *ServeConfig) { c.MaxStreams = sessionlessBytes / streamCost / 4 } // 16, and 8 from one address
	inBubble(t, wscarrier.ListenConfig{}, fewest, func(t *testing.T, b *bubble) {
		cfg := b.client()
		u, err := parseURL(cfg.URL)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		var conns []*quic.Conn
		for {
			c, err := dialQUIC(t.Context(), u, cfg)
			if err != nil {
				var de *DialError
				if !errors.As(err, &de) || !de.Refused() {
					t.Fatal(err)
				}
				break
			}
			if conns = append(conns, c); len(conns) > 200 {
				t.Fatal("no limit on connections without a session")
			}
		}
		if len(conns) != 8 {
			t.Errorf("%d connections without a session from one address, want 8", len(conns))
		}
		for _, c := range conns {
			<-c.Context().Done()
		}
		within(t, "they were closed", start, sessionWait, sessionWait+2*time.Second)
		synctest.Wait()
		b.wt.mu.Lock()
		if b.wt.sessionless != 0 || len(b.wt.perSource) != 0 {
			t.Errorf("their places are not free: %d, %v", b.wt.sessionless, b.wt.perSource)
		}
		b.wt.mu.Unlock()
		mustDial(t, cfg)
	})
}

// TestUnauthorizedMoves: a peer not yet authorized may not change its address.
func TestUnauthorizedMoves(t *testing.T) {
	inBubble(t, wscarrier.ListenConfig{AllowUnauthenticated: true}, nil, func(t *testing.T, b *bubble) {
		client, server, st := b.pair()
		b.net.Rebind()
		start := time.Now()
		_, _ = io.WriteString(st, "from elsewhere")
		<-server.Done()
		within(t, "the pipe ended", start, 0, time.Second)
		<-client.Done()
	})
}

// TestProbe is the reachability check, on a path that works and on ones that
// do not.
func TestProbe(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*bubble, *DialConfig)
		stages []wscarrier.Stage
		takes  time.Duration
		advice string // of the last stage, which fails if this is set
	}{
		{"works", nil, []wscarrier.Stage{StageUDP, StageWebTransport, StageFullSize}, 0, ""},
		{"UDP blocked", func(b *bubble, _ *DialConfig) { b.net.Block() },
			[]wscarrier.Stage{StageUDP}, DefaultHandshakeTimeout, "a firewall"},
		{"wrong token", func(_ *bubble, c *DialConfig) { c.Token = "other" },
			[]wscarrier.Stage{StageUDP, StageWebTransport}, 0, "rejected the bearer token"},
		{"wrong name", func(_ *bubble, c *DialConfig) { c.TLS.ServerName = "other.example" },
			[]wscarrier.Stage{StageUDP}, 0, "certificate does not verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inBubble(t, wscarrier.ListenConfig{}, nil, func(t *testing.T, b *bubble) {
				cfg := b.client()
				if tc.change != nil {
					tc.change(b, &cfg)
				}
				start := time.Now()
				got := Probe(t.Context(), cfg)
				within(t, "the check ended", start, tc.takes, tc.takes+time.Second)
				if len(got) != len(tc.stages) {
					t.Fatalf("%d stages, want %d: %+v", len(got), len(tc.stages), got)
				}
				for i, st := range got {
					last := i == len(got)-1
					if st.Stage != tc.stages[i] || (st.Err != nil) != (last && tc.advice != "") {
						t.Errorf("stage %d: %+v", i, st)
					}
					if last && !strings.Contains(st.Advice, tc.advice) {
						t.Errorf("advice %q, want %q", st.Advice, tc.advice)
					}
				}
			})
		})
	}
}

// TestProbeFullSize is the check's last stage on a path that has come to drop
// large packets, which the handshake would not have crossed.
func TestProbeFullSize(t *testing.T) {
	inBubble(t, wscarrier.ListenConfig{}, nil, func(t *testing.T, b *bubble) {
		cfg := b.client()
		u, err := cfg.endpoint()
		if err != nil {
			t.Fatal(err)
		}
		conn, err := dialQUIC(t.Context(), u, cfg)
		if err != nil {
			t.Fatal(err)
		}
		hdr, err := cfg.header(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		p, err := openSession(t.Context(), conn, u, hdr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = p.Close() }()
		b.net.DropOver(1000)
		start := time.Now()
		if got, err := p.probeFullSize(t.Context()); err == nil {
			t.Errorf("passed: %s", got)
		}
		within(t, "the stage ended", start, probeTries*probeWait, probeTries*probeWait)
	})
}

// TestAbort: a stream that was aborted, or whose session ended, does not look
// finished to the peer, which is told in one trip.
func TestAbort(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(client *Pipe, st carrier.Stream)
		ends bool // the peer reads a clean end
	}{
		{"closed", func(_ *Pipe, st carrier.Stream) { _ = st.Close() }, true},
		{"aborted", func(_ *Pipe, st carrier.Stream) { st.(carrier.Aborter).Abort() }, false},
		{"session closed", func(p *Pipe, _ carrier.Stream) { _ = p.Close() }, false},
		{"path given up", func(p *Pipe, _ carrier.Stream) { p.fail("test") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inBubble(t, wscarrier.ListenConfig{}, nil, func(t *testing.T, b *bubble) {
				client, server := mustDial(t, b.client()), b.accept(t)
				st, err := client.OpenStream(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				far, err := server.AcceptStream(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				// The peer is also blocked in a write that nobody reads.
				var writer sync.WaitGroup
				writer.Go(func() { _, _ = far.Write(make([]byte, 2*maxStreamWindow)) })
				if _, err := io.WriteString(st, "x"); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(far, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				tc.end(client, st)
				_, err = far.Read(make([]byte, 1))
				if err == nil || errors.Is(err, io.EOF) != tc.ends {
					t.Errorf("the peer read %v", err)
				}
				writer.Wait()
				within(t, "the peer was told", start, b.net.Delay, 5*b.net.Delay)
			})
		})
	}
}
