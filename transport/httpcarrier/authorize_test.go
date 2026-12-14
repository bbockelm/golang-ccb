package httpcarrier

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// mountedListener serves the HTTPS carrier on a WebSocket listener, as the
// broker does, with each request delayed by delay (one round trip of latency
// per exchange).
func mountedListener(t *testing.T, cfg wscarrier.ListenConfig, delay time.Duration) (*wscarrier.Listener, string) {
	t.Helper()
	cfg.Addr = "127.0.0.1:0"
	cfg.Mount = func(a wscarrier.Admission) http.Handler {
		h := Handler(ServerConfig{Admission: a})
		if delay == 0 {
			return h
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(delay)
			h.ServeHTTP(w, r)
		})
	}
	ln, err := wscarrier.Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, "http://" + ln.Addr().String() + wscarrier.DefaultPath
}

func acceptPipe(t *testing.T, ln *wscarrier.Listener) *pipe {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			ch <- c
		}
	}()
	select {
	case c := <-ch:
		t.Cleanup(func() { _ = c.Close() })
		return c.(*pipe)
	case <-time.After(10 * time.Second):
		t.Fatal("no session reached Accept")
		return nil
	}
}

func windowOf(p *pipe) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.window
}

// Without a token a session starts with the 1 MiB window and request-body
// limit, and lifts them to 8 MiB and 4 MiB once its peer is authorized; the
// client picks the larger body limit up from the broker's next ACK, and with
// it uses the full window too. A session
// that is never authorized keeps the small ones.
func TestAuthorizationLiftsTheWindowAndBodyLimit(t *testing.T) {
	ln, url := mountedListener(t, wscarrier.ListenConfig{AllowUnauthenticated: true}, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	open := func() (*client, *pipe) {
		c, err := Dial(ctx, DialConfig{URL: url, Unauthenticated: true, Proxy: wscarrier.NoProxy, Hold: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return asClient(t, c), acceptPipe(t, ln)
	}
	waiting, waitingPipe := open()
	authd, authdPipe := open()
	if ln.Unauthorized() != 2 {
		t.Fatalf("%d sessions counted as not yet authorized, want 2", ln.Unauthorized())
	}
	for _, p := range []*pipe{waitingPipe, authdPipe} {
		if p.Authorized() || windowOf(p) != wscarrier.DefaultUnauthReadLimit || p.requestLimit() != DefaultUnauthMaxBody {
			t.Fatalf("a session without a token started authorized=%v, window %d, body limit %d", p.Authorized(), windowOf(p), p.requestLimit())
		}
	}

	authdPipe.Authorize()
	if windowOf(authdPipe) != DefaultWindow || authdPipe.requestLimit() != DefaultAuthMaxBody {
		t.Fatalf("after authorization: window %d, body limit %d; want %d, %d", windowOf(authdPipe), authdPipe.requestLimit(), DefaultWindow, DefaultAuthMaxBody)
	}
	eventually(t, 5*time.Second, "the client to learn the larger body limit", func() bool {
		return authd.maxBody.Load() == DefaultAuthMaxBody
	})
	if windowOf(authd.pipe) != DefaultWindow {
		t.Fatalf("the client's window is %d once the broker authorized it, want %d", windowOf(authd.pipe), DefaultWindow)
	}
	if ln.Unauthorized() != 1 {
		t.Fatalf("after one was authorized: %d not yet authorized, want 1", ln.Unauthorized())
	}

	// The other has seen several exchanges and is unchanged.
	time.Sleep(2 * time.Second)
	if windowOf(waitingPipe) != wscarrier.DefaultUnauthReadLimit || waiting.maxBody.Load() != DefaultUnauthMaxBody || windowOf(waiting.pipe) != wscarrier.DefaultUnauthReadLimit {
		t.Fatalf("a session never authorized: broker window %d, client body limit %d, client window %d", windowOf(waitingPipe), waiting.maxBody.Load(), windowOf(waiting.pipe))
	}
}

// With a token a session is authorized from the start, with the full window
// and body limit, and is not counted among those not yet authorized.
func TestTokenSessionsStartAuthorized(t *testing.T) {
	verify := func(context.Context, string) (string, error) { return "pilot", nil }
	ln, url := mountedListener(t, wscarrier.ListenConfig{Verify: verify}, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{URL: url, Token: "a-token", Proxy: wscarrier.NoProxy, Hold: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	p := acceptPipe(t, ln)
	if !p.Authorized() || windowOf(p) != DefaultWindow || p.requestLimit() != DefaultAuthMaxBody || ln.Unauthorized() != 0 {
		t.Fatalf("a session with a token: authorized=%v, window %d, body limit %d, %d not yet authorized",
			p.Authorized(), windowOf(p), p.requestLimit(), ln.Unauthorized())
	}
	if asClient(t, c).maxBody.Load() != DefaultAuthMaxBody {
		t.Fatalf("the client's body limit is %d, want %d", asClient(t, c).maxBody.Load(), DefaultAuthMaxBody)
	}
}

// downstream times n bytes from the broker to the client.
func downstream(t *testing.T, c net.Conn, sc *pipe, n int) time.Duration {
	t.Helper()
	payload := randomBytes(uint64(n)+1, n)
	start := time.Now()
	go func() { _, _ = sc.Write(payload) }()
	got := make([]byte, n)
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("bytes differ")
	}
	return time.Since(start)
}

// upstream times n bytes from the client to the broker.
func upstream(t *testing.T, c net.Conn, sc *pipe, n int) time.Duration {
	t.Helper()
	payload := randomBytes(uint64(n), n)
	start := time.Now()
	go func() { _, _ = c.Write(payload) }()
	got := make([]byte, n)
	_ = sc.SetReadDeadline(time.Now().Add(60 * time.Second))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("bytes differ")
	}
	return time.Since(start)
}

// With 250 ms added to every exchange, the larger windows and request bodies
// an authorized session gets carry data faster both ways. Data to the node is
// bound by the window and gains several times over; data from the node gains
// less, and only a gain is required there. The delay is what makes the
// transfers bound by the exchanges rather than by CPU: under the race
// detector 16 MiB takes the client and broker about two seconds of work, so
// at 50 ms an exchange the unauthorized body limit was already as fast as the
// CPU allowed, and on a busy runner authorization showed no gain. The limits
// themselves are checked exactly by
// TestAuthorizationLiftsTheWindowAndBodyLimit.
func TestAuthorizationRaisesThroughput(t *testing.T) {
	const delay = 250 * time.Millisecond
	ln, url := mountedListener(t, wscarrier.ListenConfig{AllowUnauthenticated: true}, delay)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, DialConfig{URL: url, Unauthenticated: true, Proxy: wscarrier.NoProxy})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	sc := acceptPipe(t, ln)
	const n = 16 << 20
	upBefore, downBefore := upstream(t, c, sc, n), downstream(t, c, sc, n)
	sc.Authorize()
	eventually(t, 5*time.Second, "the client to learn the larger body limit", func() bool {
		return asClient(t, c).maxBody.Load() == DefaultAuthMaxBody
	})
	upAfter, downAfter := upstream(t, c, sc, n), downstream(t, c, sc, n)
	mib := func(d time.Duration) float64 { return float64(n>>20) / d.Seconds() }
	t.Logf("16 MiB at %v per exchange: from the node %.1f MiB/s before authorization, %.1f after; to the node %.1f before, %.1f after",
		delay, mib(upBefore), mib(upAfter), mib(downBefore), mib(downAfter))
	if upAfter >= upBefore || downAfter*2 > downBefore {
		t.Fatalf("authorization did not raise throughput: from the node %s then %s, to it %s then %s", upBefore, upAfter, downBefore, downAfter)
	}
}

// A burst of nodes without tokens -- every node redialling after a broker
// restart -- larger than the limit on sessions not yet authorized: those past
// it are told to retry, each frees its place as it is authorized, and all get
// in within seconds.
func TestABurstGetsPastTheLimitOnSessionsNotYetAuthorized(t *testing.T) {
	ln, url := mountedListener(t, wscarrier.ListenConfig{AllowUnauthenticated: true, MaxUnauthorized: 100}, 0)
	var peak atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			peak.Store(max(peak.Load(), int64(ln.Unauthorized())))
			// The broker authorizes each a moment after its first command.
			go func() { time.Sleep(50 * time.Millisecond); c.(*pipe).Authorize() }()
		}
	}()
	const nodes = 300
	var failed atomic.Int64
	var wg sync.WaitGroup
	var conns sync.Map
	start := time.Now()
	for i := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i) * 100 * time.Millisecond / nodes)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cfg := DialConfig{URL: url, Unauthenticated: true, Proxy: wscarrier.NoProxy, Hold: time.Second}
			c, err := Dial(ctx, cfg)
			var se *StatusError
			for attempt := 0; err != nil && !errors.As(err, &se) && attempt < 5; attempt++ {
				time.Sleep(200 * time.Millisecond) // a connect the test host refused; see the burst without tokens
				c, err = Dial(ctx, cfg)
			}
			if err != nil {
				failed.Add(1)
				return
			}
			conns.Store(i, c)
		}()
	}
	wg.Wait()
	eventually(t, 20*time.Second, "every node's session", func() bool { return ln.Sessions() == nodes && ln.Unauthorized() == 0 })
	took := time.Since(start)
	conns.Range(func(_, c any) bool { _ = c.(net.Conn).Close(); return true })
	if failed.Load() > 0 {
		t.Fatalf("%d of %d nodes failed to dial", failed.Load(), nodes)
	}
	if p := peak.Load(); p > 100 {
		t.Fatalf("%d sessions were not yet authorized at once, past the limit of 100", p)
	}
	if took > 15*time.Second {
		t.Fatalf("%d nodes took %s to get in", nodes, took.Round(100*time.Millisecond))
	}
	t.Logf("%d nodes in %s past a limit of 100", nodes, took.Round(100*time.Millisecond))
}
