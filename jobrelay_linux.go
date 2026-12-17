package ccbserver

import (
	"net"

	"golang.org/x/sys/unix"
)

// tcpClose is TCP_CLOSE, the state of a Linux socket that was reset, or
// that both ends have closed.
const tcpClose = 7

// tcpAborted reports whether c is a TCP connection in the closed state. One
// whose peer has ended it and that has not ended its own sending is there
// only if it was reset.
func tcpAborted(c net.Conn) bool {
	return tcpState(c, func(fd int) bool {
		info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		return err == nil && info.State == tcpClose
	})
}
