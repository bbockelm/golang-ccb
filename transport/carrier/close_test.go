package carrier

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// Closing the listener ends the sessions it runs: nothing else holds their
// pipes, so one left up would stay until its peer went away.
func TestMuxListenerCloseEndsLivePipes(t *testing.T) {
	for _, withStream := range []bool{false, true} {
		name := "idle"
		if withStream {
			name = "with a stream"
		}
		t.Run(name, func(t *testing.T) {
			opened := make(chan struct{})
			ended := make(chan struct{})
			l, addr := probationListener(t, WithFirstStreamTimeout(-1), WithPipeHooks(PipeHooks{
				Open:  func(uint64) { close(opened) },
				Close: func(uint64) { close(ended) },
			}))
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			d, err := NewMuxDialer(c)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = d.Close() }()
			<-opened

			var st net.Conn
			if withStream {
				if st, err = d.Open(t.Context()); err != nil {
					t.Fatal(err)
				}
				if _, err := l.Accept(); err != nil {
					t.Fatal(err)
				}
			}

			_ = l.Close()
			select {
			case <-ended:
			case <-time.After(10 * time.Second):
				t.Fatal("the pipe outlived its listener")
			}
			if st != nil {
				_ = st.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, err := st.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("read on a stream of the closed pipe: %v, want EOF", err)
				}
			}
		})
	}
}
