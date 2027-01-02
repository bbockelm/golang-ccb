//go:build darwin

package jobproxy

import (
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

// pcbLists dumps net.inet.tcp.pcblist_n, shared among concurrent lookups.
var pcbLists = newSnapshots(func() ([]byte, error) {
	buf, err := unix.SysctlRaw("net.inet.tcp.pcblist_n")
	if err != nil {
		return nil, fmt.Errorf("%w: net.inet.tcp.pcblist_n: %v", errOwner, err) //nolint:errorlint // one wrapped error
	}
	return buf, nil
})

// SocketOwner finds the owner of a TCP socket in the net.inet.tcp.pcblist_n
// sysctl, which any user may read. Lookups at the same time share one dump
// of it, begun after each asked.
func SocketOwner(client, server netip.AddrPort) (int, error) {
	return pcbLists.use(func(buf []byte) (int, error) { return pcbOwner(buf, client, server) })
}

// socketOwner is this platform's lookup.
var socketOwner OwnerFunc = SocketOwner
