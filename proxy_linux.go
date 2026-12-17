package ccbserver

import (
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// spliceTCP copies src to dst until src ends, with splice(2), adding the
// bytes moved to n as they are. done is false if it did nothing.
//
// ReadFrom returns only once it has moved all it was asked to, so it is asked
// for what has already arrived: a relay that moves little is counted as it
// goes, not once it has filled a chunk.
func spliceTCP(dst, src *net.TCPConn, n *atomic.Int64) (done bool, err error) {
	raw, err := src.SyscallConn()
	if err != nil {
		return false, nil
	}
	for {
		want, err := awaitBytes(raw)
		if err != nil {
			return true, &net.OpError{Op: "read", Net: "tcp", Source: src.LocalAddr(), Addr: src.RemoteAddr(), Err: err}
		}
		w, err := dst.ReadFrom(&io.LimitedReader{R: src, N: want})
		n.Add(w)
		if err != nil || w == 0 {
			return true, err
		}
	}
}

// awaitBytes waits until a connection has bytes to read, and returns how many
// there are, up to spliceChunk. At the end of the stream it is not 0, so that
// the read that follows finds it.
//
// A connection that failed, as one that was reset, returns its error. The
// kernel tells a socket's error once, to whichever call asks first, and here
// that is the peek: a read after it would find only the end of the stream.
func awaitBytes(raw interface {
	Read(func(uintptr) bool) error
}) (int64, error) {
	want := int64(1)
	var failed error
	err := raw.Read(func(fd uintptr) bool {
		for {
			n, err := unix.IoctlGetInt(int(fd), unix.TIOCINQ)
			if err != nil {
				want = spliceChunk
				return true
			}
			if n > 0 {
				want = int64(min(n, spliceChunk))
				return true
			}
			// None, which is also what the end of the stream looks like.
			// Waiting is safe only once the kernel has said there is nothing
			// to wait for yet: the poller reports the end once, and may
			// already have.
			var b [1]byte
			n, _, err = unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
			switch {
			case errors.Is(err, unix.EINTR):
				continue
			case errors.Is(err, unix.EAGAIN):
				return false
			case err != nil:
				failed = os.NewSyscallError("recvfrom", err)
				return true
			case n == 0:
				return true
			}
			// Some arrived in between: ask again how many.
		}
	})
	if err == nil {
		err = failed
	}
	return want, err
}
