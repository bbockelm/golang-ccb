package ccbserver

import (
	"net"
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
