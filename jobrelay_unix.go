//go:build unix

package ccbserver

import (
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
