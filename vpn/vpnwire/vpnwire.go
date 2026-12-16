// Package vpnwire is what the two ends of a job's network say to each other:
// the hello and plan exchanged on htc-ccb's VPN socket (session.go), and the
// framing of datagrams on a stream (datagram.go). It imports nothing but the
// standard library and x/sys, so that htc-ccb-vpn stays small.
package vpnwire

import (
	"fmt"
	"net/netip"
)

// DefaultSocket is where htc-ccb-vpn looks for htc-ccb.
const DefaultSocket = "/run/htc-ccb/vpn.sock"

// Version is the version of the exchange on the socket.
const Version = 1

// MTU is the job interface's MTU. No link between the job's kernel and the
// broker limits it -- TCP is terminated in the broker -- so it is large: one
// system call then moves many times what fits in an Ethernet frame.
const MTU = 32 << 10

// DefaultAddress and DefaultGateway are a session's addresses when its hello
// names none. Sessions share nothing, so they may all use the same ones.
var (
	DefaultAddress = netip.MustParsePrefix("10.77.0.2/24")
	DefaultGateway = netip.MustParseAddr("10.77.0.1")
)

// Hello opens a session. It is sent with the tun's descriptor attached.
type Hello struct {
	Version int `json:"version"`
	// Label says what the session is for, for the broker's log only.
	Label string `json:"label,omitempty"`
	// Address is the job's address and its subnet, and Gateway the address
	// in it that the broker answers on. Unset, the broker chooses.
	Address netip.Prefix `json:"address,omitzero"`
	Gateway netip.Addr   `json:"gateway,omitzero"`
}

// Plan is the broker's answer: how to set the interface up, or why there is
// no session.
type Plan struct {
	Error   string       `json:"error,omitempty"`
	Address netip.Prefix `json:"address,omitzero"`
	Gateway netip.Addr   `json:"gateway,omitzero"`
	DNS     netip.Addr   `json:"dns,omitzero"`
	MTU     int          `json:"mtu,omitempty"`
}

// Plan returns the plan for a session opened with h.
func (h Hello) Plan() (Plan, error) {
	if h.Version != Version {
		return Plan{}, fmt.Errorf("version %d of the VPN socket protocol is not supported; this broker speaks version %d", h.Version, Version)
	}
	addr, gw := h.Address, h.Gateway
	if !addr.IsValid() && !gw.IsValid() {
		addr, gw = DefaultAddress, DefaultGateway
	}
	switch {
	case !addr.IsValid() || !addr.Addr().Is4():
		return Plan{}, fmt.Errorf("the job's address %s is not an IPv4 address and prefix length", addr)
	case !gw.Is4() || !addr.Contains(gw):
		return Plan{}, fmt.Errorf("the gateway %s is not in the job's subnet %s", gw, addr.Masked())
	case gw == addr.Addr():
		return Plan{}, fmt.Errorf("the job's address and the gateway are both %s", gw)
	case addr.Addr().IsLoopback() || addr.Addr().IsMulticast() || addr.Addr().IsUnspecified():
		return Plan{}, fmt.Errorf("the job cannot have the address %s", addr.Addr())
	}
	return Plan{Address: addr, Gateway: gw, DNS: gw, MTU: MTU}, nil
}
