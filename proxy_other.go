//go:build !linux

package ccbserver

import (
	"net"
	"sync/atomic"
)

// spliceTCP does nothing: only Linux moves bytes between two TCP connections
// in the kernel, and elsewhere ReadFrom copies through userspace itself.
func spliceTCP(_, _ *net.TCPConn, _ *atomic.Int64) (done bool, err error) { return false, nil }
