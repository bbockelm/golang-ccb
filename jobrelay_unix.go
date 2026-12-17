//go:build unix

package ccbserver

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// tcpFailed reports whether c is a TCP connection that was reset or timed out,
// which nothing is told that is neither reading from it nor writing to it.
func tcpFailed(c net.Conn) bool {
	t, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := t.SyscallConn()
	if err != nil {
		return false
	}
	failed := false
	_ = raw.Control(func(fd uintptr) {
		p := []unix.PollFd{{Fd: int32(fd)}}
		n, err := unix.Poll(p, 0)
		failed = err == nil && n > 0 && p[0].Revents&unix.POLLERR != 0
	})
	return failed
}

// tcpReadEnded reports whether c is a TCP connection that a read would find
// at its end at once, as one that its peer has ended or reset.
func tcpReadEnded(c net.Conn) bool {
	t, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := t.SyscallConn()
	if err != nil {
		return false
	}
	ended := false
	_ = raw.Control(func(fd uintptr) {
		var b [1]byte
		n, _, err := unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
		ended = err == nil && n == 0 || err != nil && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR)
	})
	return ended
}

// tcpState is what is of c's socket, if c is a TCP connection.
func tcpState(c net.Conn, is func(fd int) bool) bool {
	t, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := t.SyscallConn()
	if err != nil {
		return false
	}
	yes := false
	_ = raw.Control(func(fd uintptr) { yes = is(int(fd)) })
	return yes
}
