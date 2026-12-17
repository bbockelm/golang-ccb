package ccbserver

import (
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestAwaitBytesNeverSplitsWhatArrived: however the bytes' arrival falls
// against the two questions awaitBytes asks the kernel, it reports all of
// them, and it returns at the end of the stream.
func TestAwaitBytesNeverSplitsWhatArrived(t *testing.T) {
	side, peer := tcpPair(t)
	raw, err := side.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	for i := range 20000 {
		go func() { _, _ = peer.Write([]byte("ping")) }()
		n, err := awaitBytes(raw)
		if err != nil || n != 4 {
			t.Fatalf("round %d: %d bytes, %v; want 4", i, n, err)
		}
		if _, err := side.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	// The end may come before or while it waits.
	for _, wait := range []time.Duration{0, 50 * time.Millisecond} {
		side, peer := tcpPair(t)
		raw, err := side.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		if wait == 0 {
			_ = peer.Close()
			time.Sleep(20 * time.Millisecond)
		}
		go func() { defer close(done); _, _ = awaitBytes(raw) }()
		time.Sleep(wait)
		_ = peer.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("still waiting after the end of the stream")
		}
	}
}

// TestSpliceTCPPassesOnAReset: a connection reset while the relay waits for
// it ends the relay with the reset, not as if it had ended cleanly.
func TestSpliceTCPPassesOnAReset(t *testing.T) {
	for _, wait := range []bool{false, true} {
		src, peer := tcpPair(t)
		dst, _ := tcpPair(t)
		done := make(chan error, 1)
		if !wait {
			reset(peer)
			// Poll, which leaves the error for the relay to find.
			for deadline := time.Now().Add(5 * time.Second); !tcpFailed(src); {
				if time.Now().After(deadline) {
					t.Fatal("the reset never arrived")
				}
				time.Sleep(time.Millisecond)
			}
		}
		go func() {
			_, err := spliceTCP(dst.(*net.TCPConn), src.(*net.TCPConn), new(atomic.Int64))
			done <- err
		}()
		if wait {
			reset(peer)
		}
		select {
		case err := <-done:
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("reset while waiting is %v: the relay ended with %v, want a reset", wait, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("reset while waiting is %v: the relay is still waiting", wait)
		}
	}
}
