package carrier

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// The probation tells the Expired hook of a pipe it closes whose peer had
// to be authorized and was not, and only of such a pipe.
func TestProbationTellsExpired(t *testing.T) {
	for _, tc := range []struct {
		name string
		pre  bool
		want int32
	}{
		{"not authorized", false, 1},
		{"authorized on arrival", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := tcpListener(t)
			var expired atomic.Int32
			var last atomic.Value
			closed := make(chan struct{}, 1)
			pipes := make(chan net.Conn, 4)
			ml := NewMuxListener(trackedListener{Listener: inner, pre: tc.pre, pipes: pipes},
				WithFirstStreamTimeout(50*time.Millisecond),
				WithFirstBytesTimeout(time.Hour),
				WithPipeHooks(PipeHooks{
					Expired: func(p net.Conn) { expired.Add(1); last.Store(p) },
					Close:   func(uint64) { closed <- struct{}{} },
				}))
			t.Cleanup(func() { _ = ml.Close() })
			c, err := net.Dial("tcp", inner.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			d, err := NewMuxDialer(c)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			pipe := <-pipes
			select {
			case <-closed:
			case <-time.After(10 * time.Second):
				t.Fatal("the probation never closed the pipe")
			}
			if n := expired.Load(); n != tc.want {
				t.Fatalf("Expired ran %d times, want %d", n, tc.want)
			}
			if tc.want > 0 && last.Load() != pipe {
				t.Fatal("Expired was not handed the pipe")
			}
		})
	}
}
