package vpnwire

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// packetPipe is a connected datagram socket made of a pipe, whose writes are
// each one read of the other end's if that has room.
func packetPipe() (socket, peer net.Conn) { return net.Pipe() }

func TestDatagramStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sock, peer := packetPipe()
		s := NewDatagramStream(sock)
		defer func() { _ = s.Close() }()

		// Datagrams come out framed, however little is read at a time.
		go func() {
			_, _ = peer.Write([]byte("abc"))
			_, _ = peer.Write([]byte("de"))
		}()
		got := make([]byte, 9)
		for i := range got {
			if _, err := io.ReadFull(s, got[i:i+1]); err != nil {
				t.Fatal(err)
			}
		}
		if want := "\x00\x03abc\x00\x02de"; string(got) != want {
			t.Errorf("read %q, want %q", got, want)
		}

		// Frames become datagrams, however they are cut up.
		datagrams := make(chan []byte, 4)
		go func() {
			buf := make([]byte, 100)
			for {
				n, err := peer.Read(buf)
				if err != nil {
					close(datagrams)
					return
				}
				datagrams <- bytes.Clone(buf[:n])
			}
		}()
		for _, part := range []string{"\x00", "\x02x", "y\x00\x01", "z\x00\x03uv", "w"} {
			if n, err := s.Write([]byte(part)); n != len(part) || err != nil {
				t.Fatalf("Write = %d, %v", n, err)
			}
		}
		for _, want := range []string{"xy", "z", "uvw"} {
			if d := <-datagrams; string(d) != want {
				t.Errorf("datagram %q, want %q", d, want)
			}
		}

		// Idle, it ends: after two minutes, having been used both ways.
		start := time.Now()
		if _, err := s.Read(got); err != io.EOF { //nolint:errorlint // what a relay looks for
			t.Errorf("idle read: %v", err)
		}
		if d := time.Since(start); d != datagramIdle {
			t.Errorf("ended after %s idle, want %s", d, datagramIdle)
		}
	})
}

// A flow nothing has answered ends sooner.
func TestDatagramStreamUnanswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sock, peer := packetPipe()
		s := NewDatagramStream(sock)
		defer func() { _ = s.Close() }()
		go func() { _, _ = io.Copy(io.Discard, peer) }()
		if _, err := s.Write([]byte("\x00\x01a")); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := s.Read(make([]byte, 1)); err != io.EOF { //nolint:errorlint // what a relay looks for
			t.Errorf("read: %v", err)
		}
		if d := time.Since(start); d != datagramOpenIdle {
			t.Errorf("ended after %s, want %s", d, datagramOpenIdle)
		}
	})
}
