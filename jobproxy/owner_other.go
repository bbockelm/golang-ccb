//go:build !darwin && !linux

package jobproxy

import "net/netip"

// SocketOwner has no way to find a connection's owner here.
func SocketOwner(netip.AddrPort, netip.AddrPort) (int, error) { return 0, ErrNoOwnerLookup }

// socketOwner is nil: the broker refuses every connection unless told not to
// check owners.
var socketOwner OwnerFunc
