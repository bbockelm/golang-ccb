package wscarrier

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
)

// bufRecorder records each socket buffer size set, per connection.
type bufRecorder struct {
	mu   sync.Mutex
	sets map[net.Conn][]int
}

func newBufRecorder() *bufRecorder { return &bufRecorder{sets: map[net.Conn][]int{}} }

func (b *bufRecorder) set(c net.Conn, size int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sets[c] = append(b.sets[c], size)
}

// only returns the sizes set on the one connection there is.
func (b *bufRecorder) only(t *testing.T) []int {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.sets) != 1 {
		t.Fatalf("buffers were set on %d connections, want 1", len(b.sets))
	}
	for _, s := range b.sets {
		return append([]int(nil), s...)
	}
	return nil
}

func (b *bufRecorder) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.sets)
}

func sameInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Without a token, an accepted connection starts with small socket buffers,
// set on the connection itself as it is accepted, and gets the authorized
// size once the pipe on it is authorized -- once, over plain HTTP and TLS.
func TestSocketBuffersFollowAuthorization(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		name := "plain"
		if useTLS {
			name = "tls"
		}
		t.Run(name, func(t *testing.T) {
			rec := newBufRecorder()
			cfg := ListenConfig{AllowUnauthenticated: true, SetSocketBuffer: rec.set,
				UnauthorizedSocketBuffer: 16 << 10, AuthorizedSocketBuffer: 2 << 20}
			var clientTLS *tls.Config
			if useTLS {
				cfg.TLS, clientTLS = proxytest.SelfSignedTLS(t)
			}
			ln, base := listenLocal(t, cfg)
			if useTLS {
				base = "wss" + base[len("ws"):]
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := Dial(ctx, DialConfig{URL: base, Unauthenticated: true, Proxy: NoProxy, TLS: clientTLS})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { go c.Close() }()
			s := acceptOne(t, ln)
			if got := rec.only(t); !sameInts(got, []int{16 << 10}) {
				t.Fatalf("before authorization the buffers were set to %v, want [16384]", got)
			}
			s.(authorizer).Authorize()
			s.(authorizer).Authorize()
			if got := rec.only(t); !sameInts(got, []int{16 << 10, 2 << 20}) {
				t.Fatalf("after authorization the buffers were set to %v, want [16384 2097152]", got)
			}
			for conn := range rec.sets {
				if _, isTCP := conn.(*net.TCPConn); !isTCP {
					t.Fatalf("the buffers were set on a %T, not the accepted TCP connection", conn)
				}
			}
		})
	}
}

// With a token, or with the buffers left alone, nothing is set.
func TestSocketBuffersLeftAlone(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  ListenConfig
		tok  string
	}{
		{"token", ListenConfig{Verify: staticVerifier("good")}, "good"},
		{"off", ListenConfig{AllowUnauthenticated: true, UnauthorizedSocketBuffer: -1}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := newBufRecorder()
			tc.cfg.SetSocketBuffer = rec.set
			ln, base := listenLocal(t, tc.cfg)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := Dial(ctx, DialConfig{URL: base, Token: tc.tok, Unauthenticated: tc.tok == "", Proxy: NoProxy})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { go c.Close() }()
			s := acceptOne(t, ln)
			s.(authorizer).Authorize()
			if n := rec.count(); n != 0 {
				t.Fatalf("buffers were set on %d connections, want none", n)
			}
		})
	}
}

// The default setter sets a TCP connection's buffers and leaves anything
// else alone.
func TestSetSocketBufferDefault(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	setSocketBuffer(c, 32<<10) // must not fail on a real socket
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	setSocketBuffer(a, 32<<10) // nothing to set; must not panic
}
