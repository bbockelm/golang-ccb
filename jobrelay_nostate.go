//go:build !linux && !darwin

package ccbserver

import "net"

// tcpAborted reports nothing here.
func tcpAborted(net.Conn) bool { return false }
