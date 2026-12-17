package ccbserver

import (
	"net"

	"golang.org/x/sys/unix"
)

// tcpsClosed is TCPS_CLOSED, the state of a socket that was reset, or that
// both ends have closed.
const tcpsClosed = 0

// tcpAborted reports whether c is a TCP connection in the closed state. One
// whose peer has ended it and that has not ended its own sending is there
// only if it was reset.
func tcpAborted(c net.Conn) bool {
	return tcpState(c, func(fd int) bool {
		info, err := unix.GetsockoptTCPConnectionInfo(fd, unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		return err == nil && info.State == tcpsClosed
	})
}
