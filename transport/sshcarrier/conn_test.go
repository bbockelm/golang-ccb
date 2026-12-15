package sshcarrier

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// A net.Conn may be closed while another goroutine writes to it, and yamux
// does. Nothing here orders the two calls, so the race detector reports any
// state they share unguarded, however they happen to be scheduled.
func TestCloseDuringWrite(t *testing.T) {
	for name, end := range map[string]func(net.Conn) error{
		"Close":      net.Conn.Close,
		"CloseWrite": func(c net.Conn) error { return c.(interface{ CloseWrite() error }).CloseWrite() },
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestSSHServer(t, func(_ string, stdin io.Reader, _, _ io.Writer) int {
				_, _ = io.Copy(io.Discard, stdin)
				return 0
			})
			conn := dialTest(t, s.config("relay"))
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() {
				<-start
				_, _ = conn.Write([]byte("ping"))
			})
			wg.Go(func() {
				<-start
				_ = end(conn)
			})
			close(start)
			wg.Wait()
		})
	}
}

// Close must end a Write that is waiting for the far side to read, not wait
// for it, and a CloseWrite queued behind that Write with it.
func TestCloseEndsABlockedWrite(t *testing.T) {
	reading := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	s := newTestSSHServer(t, func(_ string, stdin io.Reader, _, _ io.Writer) int {
		_, _ = io.ReadFull(stdin, make([]byte, 1))
		close(reading)
		<-release // and read no more
		return 0
	})
	conn := dialTest(t, s.config("relay"))

	wrote := make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 16<<20)) // more than the SSH window
		wrote <- err
	}()
	<-reading // the Write is under way, and cannot finish

	halfClosed := make(chan struct{})
	go func() {
		_ = conn.(interface{ CloseWrite() error }).CloseWrite()
		close(halfClosed)
	}()
	closed := make(chan struct{})
	go func() {
		_ = conn.Close()
		close(closed)
	}()

	timeout := time.After(30 * time.Second)
	for _, step := range []struct {
		what string
		done <-chan struct{}
	}{{"Close", closed}, {"CloseWrite", halfClosed}} {
		select {
		case <-step.done:
		case <-timeout:
			t.Fatalf("%s is stuck behind a blocked Write", step.what)
		}
	}
	select {
	case err := <-wrote:
		if err == nil {
			t.Fatal("the Write reported success on a closed pipe")
		}
	case <-timeout:
		t.Fatal("Close did not end the blocked Write")
	}
}
