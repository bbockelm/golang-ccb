package carrier

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// authPipe is a carrier pipe whose peer must be authorized, as the WebSocket
// and HTTPS carriers' pipes are without a token.
type authPipe struct {
	net.Conn
	pre   bool
	calls *atomic.Int32
}

func (p *authPipe) Authorized() bool { return p.pre }
func (p *authPipe) Authorize()       { p.calls.Add(1) }

// authListener wraps each accepted connection in an authPipe.
type authListener struct {
	net.Listener
	pre   bool
	calls *atomic.Int32
}

func (l authListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &authPipe{Conn: c, pre: l.pre, calls: l.calls}, nil
}

// pipeWithStream opens a pipe to a MuxListener over inner, opens one stream,
// and returns the dialer and the broker's side of the stream.
func pipeWithStream(t *testing.T, inner net.Listener, probation time.Duration) (*MuxDialer, net.Conn) {
	t.Helper()
	l := NewMuxListener(inner, WithFirstStreamTimeout(probation))
	t.Cleanup(func() { _ = l.Close() })
	c, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewMuxDialer(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	st, err := d.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return d, srv
}

func tcpListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// survives reports whether the pipe behind d is still open well past the
// probation interval.
func survives(d *MuxDialer, probation time.Duration) bool {
	time.Sleep(3 * probation)
	return !d.Closed()
}

// A pipe whose peer must be authorized is not kept by opening a stream: it is
// closed at the end of its probation unless a command over it was authorized.
func TestProbationRequiresAuthorization(t *testing.T) {
	const probation = 300 * time.Millisecond
	t.Run("never authorized", func(t *testing.T) {
		var calls atomic.Int32
		d, _ := pipeWithStream(t, authListener{Listener: tcpListener(t), calls: &calls}, probation)
		if survives(d, probation) {
			t.Fatal("a pipe that opened a stream but was never authorized outlived its probation")
		}
	})
	t.Run("authorized", func(t *testing.T) {
		var calls atomic.Int32
		d, srv := pipeWithStream(t, authListener{Listener: tcpListener(t), calls: &calls}, probation)
		if !AuthorizePipe(srv) {
			t.Fatal("AuthorizePipe did not recognise a stream from a MuxListener")
		}
		AuthorizePipe(srv) // again: no effect
		if !survives(d, probation) {
			t.Fatal("an authorized pipe was closed by its probation")
		}
		if n := calls.Load(); n != 1 {
			t.Fatalf("the pipe's Authorize ran %d times, want once", n)
		}
	})
	t.Run("authorized at admission", func(t *testing.T) {
		var calls atomic.Int32
		d, _ := pipeWithStream(t, authListener{Listener: tcpListener(t), pre: true, calls: &calls}, probation)
		if !survives(d, probation) {
			t.Fatal("a pipe authorized at admission, with a stream open, was closed by its probation")
		}
	})
	t.Run("transport without authorization", func(t *testing.T) {
		d, _ := pipeWithStream(t, tcpListener(t), probation)
		if !survives(d, probation) {
			t.Fatal("a pipe on a transport with no authorization, with a stream open, was closed by its probation")
		}
	})
}

func TestAuthorizePipeIgnoresOtherConns(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if AuthorizePipe(a) {
		t.Fatal("AuthorizePipe accepted a connection that is not a carrier stream")
	}
}
