package httpcarrier

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// Data written before Close still reaches the peer, with EOF after it, even
// when the peer's window holds it back at the moment of Close: the client keeps
// polling after Close, which is how it hears the window open.
func TestCloseDeliversDataHeldBackByTheWindow(t *testing.T) {
	const window = 64 << 10
	ts := startServer(t, serverOpts{window: window})
	c := dial(t, ts, DialConfig{Window: window, Hold: time.Second})
	sc := ts.accept(t)

	payload := randomBytes(21, 2*window)
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = c.Close()
	// The scenario: a reader that starts late, after the poll held at Close
	// has ended, but well inside the 5 s closing grace.
	time.Sleep(1500 * time.Millisecond)
	_ = sc.SetReadDeadline(time.Now().Add(8 * time.Second))
	got, err := io.ReadAll(sc)
	if err != nil {
		t.Fatalf("server read %d of %d bytes, then %v; want all of them and EOF", len(got), len(payload), err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("server read %d bytes, differing from the %d written", len(got), len(payload))
	}
}

// The broker side closes a pipe it had stopped reading, its receive buffer
// full, and the client then closes too. Closing discards the unread data and
// opens the window, so the client's remaining data and FIN go out and the
// session and its admission slot end promptly, as a WebSocket's do.
func TestSessionEndsWhenBothCloseWithUnreadData(t *testing.T) {
	const window = 64 << 10
	ts := startServer(t, serverOpts{window: window})
	c := dial(t, ts, DialConfig{Window: window, Hold: time.Second})
	sc := ts.accept(t)
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(randomBytes(51, window+1000)); err != nil {
		t.Fatal(err)
	}
	_ = sc.Close()
	_ = c.Close()
	eventually(t, 10*time.Second, "the session and its slot to go", func() bool {
		return ts.srv.Sessions() == 0 && ts.held.Load() == 0
	})
}

// One-way bulk transfers with a small window, where the reader's window
// updates -- the client's standalone ACK upstream, the broker's ACK inside a
// held poll downstream -- are the only thing that moves the writer. With a hold
// much longer than the transfer should take, a missing or late window update
// shows up as a stall of one hold per window.
func TestOneWayTransfersAreNotPacedByTheHold(t *testing.T) {
	const window = 64 << 10
	const hold = 5 * time.Second
	payload := randomBytes(31, 2<<20)
	for _, dir := range []string{"downstream", "upstream"} {
		t.Run(dir, func(t *testing.T) {
			ts := startServer(t, serverOpts{window: window})
			c := dial(t, ts, DialConfig{Window: window, Hold: hold})
			sc := ts.accept(t)
			w, r := sc, c
			if dir == "upstream" {
				w, r = c, sc
			}
			start := time.Now()
			go func() { _, _ = w.Write(payload) }()
			got := make([]byte, len(payload))
			_ = r.SetReadDeadline(time.Now().Add(60 * time.Second))
			if _, err := io.ReadFull(r, got); err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("bytes differ")
			}
			if d := time.Since(start); d > hold {
				t.Fatalf("%d bytes through a %d-byte window took %s, more than one %s hold", len(payload), window, d.Round(time.Millisecond), hold)
			} else {
				t.Logf("took %s", d.Round(time.Millisecond))
			}
		})
	}
}

// slowTransport delivers response bodies at about rate bytes/second, as a slow
// link does.
type slowTransport struct {
	base http.RoundTripper
	rate int
}

func (s slowTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := s.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &slowBody{ReadCloser: resp.Body, rate: s.rate}
	return resp, nil
}

type slowBody struct {
	io.ReadCloser
	rate int
}

func (b *slowBody) Read(p []byte) (int, error) {
	if len(p) > 8<<10 {
		p = p[:8<<10]
	}
	n, err := b.ReadCloser.Read(p)
	time.Sleep(time.Duration(n) * time.Second / time.Duration(b.rate))
	return n, err
}

// A bulk download over a link far slower than the 4 MiB response cap can fill
// in a hold: streamed polls end at the hold and the next takes over, and
// frames that arrive count as progress, so the grace period never runs out
// while data is moving. (Grace is lowered to keep the test short.)
func TestSlowLinkBulkDownstreamSurvives(t *testing.T) {
	ts := startServer(t, serverOpts{window: 32 << 20})
	c := dial(t, ts, DialConfig{
		Transport: slowTransport{base: &http.Transport{}, rate: 120 << 10},
		Hold:      time.Second,
		Grace:     10 * time.Second,
		Window:    32 << 20,
	})
	sc := ts.accept(t)
	payload := randomBytes(41, 5<<20)
	go func() { _, _ = sc.Write(payload) }()
	got := make([]byte, len(payload))
	_ = c.SetReadDeadline(time.Now().Add(90 * time.Second))
	start := time.Now()
	n, err := io.ReadFull(c, got)
	if err != nil {
		t.Fatalf("after %s and %d of %d bytes: %v", time.Since(start).Round(time.Second), n, len(payload), err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the bytes downloaded differ from those sent")
	}
	// Every poll ended cleanly: none ran into a timeout on either side.
	if f := asClient(t, c).failures.Load(); f != 0 {
		t.Errorf("%d exchanges failed during a healthy download", f)
	}
}

// Sessions closed from either end leave no goroutines behind.
func TestNoGoroutineLeakAcrossSessions(t *testing.T) {
	for _, who := range []string{"client-first", "server-first"} {
		t.Run(who, func(t *testing.T) {
			ts := startServer(t, serverOpts{})
			// warm up the server's janitor and the test server
			before := runtime.NumGoroutine()
			for i := range 10 {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				c, err := Dial(ctx, DialConfig{URL: ts.url, Unauthenticated: true, Proxy: wscarrier.NoProxy, Hold: time.Second})
				cancel()
				if err != nil {
					t.Fatal(err)
				}
				var sc net.Conn
				select {
				case sc = <-ts.conns:
				case <-time.After(10 * time.Second):
					t.Fatal("no accept")
				}
				echo(sc)
				roundTrip(t, c, randomBytes(uint64(i), 10<<10), 10*time.Second)
				if who == "client-first" {
					_ = c.Close()
					_ = sc.Close()
				} else {
					_ = sc.Close()
					_ = c.Close()
				}
			}
			eventually(t, 15*time.Second, "sessions to end", func() bool { return ts.srv.Sessions() == 0 && ts.held.Load() == 0 })
			deadline := time.Now().Add(15 * time.Second)
			for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
				time.Sleep(100 * time.Millisecond)
			}
			if n := runtime.NumGoroutine(); n > before+2 {
				buf := make([]byte, 1<<20)
				buf = buf[:runtime.Stack(buf, true)]
				t.Fatalf("%d goroutines before, %d after 10 sessions\n%s", before, n, buf)
			}
		})
	}
}

// Full duplex bulk with tiny windows, both directions at once, plain and
// lossy: no deadlock, no lost or duplicated bytes.
func TestFullDuplexTinyWindows(t *testing.T) {
	for _, lossySeed := range []uint64{0, 7, 8} {
		t.Run(fmt.Sprint("lossy", lossySeed), func(t *testing.T) {
			const window = 16 << 10
			ts := startServer(t, serverOpts{window: window})
			cfg := DialConfig{Window: window, Hold: time.Second, Grace: 30 * time.Second}
			var lossy *lossyTransport
			if lossySeed != 0 {
				lossy = newLossy(lossySeed)
				cfg.Transport = lossy
			}
			c := dial(t, ts, cfg)
			sc := ts.accept(t)
			if lossy != nil {
				lossy.enabled.Store(true)
				defer lossy.replays.Wait()
				defer lossy.enabled.Store(false)
			}
			up, down := randomBytes(lossySeed+100, 1<<20), randomBytes(lossySeed+200, 1<<20)
			var wg sync.WaitGroup
			check := func(name string, w, r net.Conn, p []byte) {
				defer wg.Done()
				go func() { _, _ = w.Write(p) }()
				got := make([]byte, len(p))
				_ = r.SetReadDeadline(time.Now().Add(60 * time.Second))
				if _, err := io.ReadFull(r, got); err != nil {
					t.Errorf("%s: %v", name, err)
					return
				}
				if !bytes.Equal(got, p) {
					t.Errorf("%s: bytes differ", name)
				}
			}
			wg.Add(2)
			go check("up", c, sc, up)
			go check("down", sc, c, down)
			wg.Wait()
		})
	}
}
