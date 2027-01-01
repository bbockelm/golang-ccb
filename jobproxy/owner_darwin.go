//go:build darwin

package jobproxy

import (
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

// SocketOwner finds the owner of a TCP socket in the net.inet.tcp.pcblist_n
// sysctl, which any user may read.
func SocketOwner(client, server netip.AddrPort) (int, error) {
	buf, err := unix.SysctlRaw("net.inet.tcp.pcblist_n")
	if err != nil {
		return 0, fmt.Errorf("%w: net.inet.tcp.pcblist_n: %v", errOwner, err) //nolint:errorlint // one wrapped error
	}
	return pcbOwner(buf, client, server)
}

// socketOwner is this platform's lookup.
var socketOwner OwnerFunc = SocketOwner
