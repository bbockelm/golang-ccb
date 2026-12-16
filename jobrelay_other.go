//go:build !unix

package ccbserver

import "net"

// tcpFailed reports nothing here.
func tcpFailed(net.Conn) bool { return false }

// tcpReadEnded reports nothing here.
func tcpReadEnded(net.Conn) bool { return false }
