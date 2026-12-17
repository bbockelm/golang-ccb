//go:build unix

package vpn

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// session is one job's network: its interface and an IP stack of its own.
//
// The stack takes packets to any address (promiscuous) and answers from any
// (spoofing), which makes it a router rather than a host: a SYN, or a datagram
// of no flow yet, reaches a forwarder, which opens the flow at the exit and
// relays it.
//
// The job owns its end of the interface and can send any packet at all, so
// nothing in one is trusted. Who the job is comes from the socket; where it
// may go is the exit's decision.
type session struct {
	srv   *Server
	label string
	uid   uint32
	plan  vpnwire.Plan
	tun   tun
	udp   bool // the exit relays UDP

	stack *stack.Stack
	link  *link
	ctx   context.Context // ends with the session
	end   context.CancelFunc

	flows        atomic.Int64 // open now
	flowsOpened  atomic.Int64
	flowsRefused atomic.Int64
	lookups      chan struct{} // the DNS queries being answered
	dnsShare     dnsShare      // the lookups it started
}

const (
	nicID = tcpip.NICID(1)

	// maxOpening is how many connections of one session may be waiting for
	// the exit to reach their destination. The stack drops a SYN past it,
	// which the job's kernel sends again a second later.
	maxOpening = 64
	// maxLookups is how many DNS queries of one session are answered at once.
	// One past it is dropped, and its sender asks again.
	maxLookups = 64

	// timeWait is short because packets on the interface cannot be late.
	timeWait = 5 * time.Second
)

func newSession(s *Server, uid uint32, label string, plan vpnwire.Plan, t tun, udpToo bool) (_ *session, err error) {
	sess := &session{srv: s, label: label, uid: uid, plan: plan, tun: t, udp: udpToo,
		lookups: make(chan struct{}, maxLookups)}
	sess.ctx, sess.end = context.WithCancel(context.Background())
	sess.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	defer func() {
		if err != nil {
			sess.close()
		}
	}()
	sess.link = &link{tun: t, mtu: uint32(plan.MTU)}

	failed := func(what string, terr tcpip.Error) error { return fmt.Errorf("vpn: %s: %s", what, terr) }
	if terr := sess.stack.CreateNIC(nicID, sess.link); terr != nil {
		return nil, failed("creating the interface", terr)
	}
	gw := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{
		Address: tcpip.AddrFrom4(plan.Gateway.As4()), PrefixLen: plan.Address.Bits()}}
	if terr := sess.stack.AddProtocolAddress(nicID, gw, stack.AddressProperties{}); terr != nil {
		return nil, failed("adding the gateway address", terr)
	}
	if terr := sess.stack.SetPromiscuousMode(nicID, true); terr != nil {
		return nil, failed("accepting any destination", terr)
	}
	if terr := sess.stack.SetSpoofing(nicID, true); terr != nil {
		return nil, failed("answering from any address", terr)
	}
	sess.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	sack, tw := tcpip.TCPSACKEnabled(true), tcpip.TCPTimeWaitTimeoutOption(timeWait)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: flowBuffer, Max: flowBuffer}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: flowBuffer, Max: flowBuffer}
	for _, o := range []tcpip.SettableTransportProtocolOption{&sack, &tw, &rcv, &snd} {
		if terr := sess.stack.SetTransportProtocolOption(tcp.ProtocolNumber, o); terr != nil {
			return nil, failed("configuring TCP", terr)
		}
	}

	// Lookups come from a new port each, so they share one socket rather than
	// being a flow each.
	dns, err := gonet.DialUDP(sess.stack, &tcpip.FullAddress{NIC: nicID,
		Addr: tcpip.AddrFrom4(plan.DNS.As4()), Port: dnsPort}, nil, ipv4.ProtocolNumber)
	if err != nil {
		return nil, fmt.Errorf("vpn: serving DNS: %w", err)
	}
	go sess.serveDNS(dns, 0)

	tf := tcp.NewForwarder(sess.stack, 0, maxOpening, sess.openTCP)
	sess.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(sess.stack, sess.openUDP)
	sess.stack.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	return sess, nil
}

// close ends every flow and discards the stack.
func (sess *session) close() {
	sess.end()
	_ = sess.tun.Close()
	sess.stack.Close()
	sess.stack.Wait()
}

// readPackets gives the stack what the job sends, until the interface fails or
// is closed.
func (sess *session) readPackets() error {
	buf := make([]byte, 1<<16)
	for {
		n, err := sess.tun.read(buf)
		if err != nil {
			return fmt.Errorf("reading the interface: %w", err)
		}
		if n > 0 && sess.wanted(buf[:n]) {
			sess.link.deliver(buf[:n])
		}
	}
}

// wanted reports whether the stack should see a packet. It answers pings to
// any address, as if it were that host, so it sees only those to the gateway.
func (sess *session) wanted(p []byte) bool {
	ip := header.IPv4(p)
	if len(p) < header.IPv4MinimumSize || header.IPVersion(p) != header.IPv4Version {
		return false // the job's kernel also speaks IPv6
	}
	return ip.TransportProtocol() != header.ICMPv4ProtocolNumber ||
		ip.DestinationAddress() == tcpip.AddrFrom4(sess.plan.Gateway.As4())
}

// destination is where the packet that opened a flow was going.
func destination(id stack.TransportEndpointID) netip.AddrPort {
	a, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return netip.AddrPortFrom(a, id.LocalPort)
}

// local reports whether a is on the interface itself, where there is nobody
// but the job and the gateway.
func (sess *session) local(a netip.Addr) bool {
	return sess.plan.Address.Contains(a) || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// takeFlow counts a flow against the session's cap and the memory of all. It
// is released once nothing is held for the flow any more.
func (sess *session) takeFlow() (release func(), ok bool) {
	n := sess.flows.Add(1)
	if n > int64(sess.srv.cfg.MaxFlows) || !sess.srv.memory.take(n-1) {
		sess.flows.Add(-1)
		sess.flowsRefused.Add(1)
		return nil, false
	}
	sess.flowsOpened.Add(1)
	return func() {
		sess.srv.memory.give()
		sess.flows.Add(-1)
	}, true
}

// openTCP handles a SYN, on a goroutine of its own. The job's connect succeeds
// once the exit has reached the destination, and is refused if it cannot.
func (sess *session) openTCP(r *tcp.ForwarderRequest) {
	dst := destination(r.ID())
	dns := sess.isDNS(dst)
	if !dns && sess.local(dst.Addr()) {
		r.Complete(true)
		return
	}
	release, ok := sess.takeFlow()
	if !ok {
		r.Complete(true)
		return
	}
	defer release()
	answered := false
	var conn *tcpConn
	defer func() {
		if conn != nil {
			conn.drain(sess.ctx)
		}
	}()
	accept := func() (net.Conn, error) {
		answered = true
		var wq waiter.Queue
		ep, terr := r.CreateEndpoint(&wq)
		if terr != nil {
			r.Complete(true)
			return nil, fmt.Errorf("the job's end of the connection: %s", terr)
		}
		r.Complete(false)
		conn = newTCPConn(&wq, ep)
		return conn, nil
	}
	if dns {
		if c, err := accept(); err == nil {
			sess.serveDNSStream(c)
		}
		return
	}
	_ = sess.srv.cfg.Network.Relay(sess.ctx, sess.flow("tcp", dst), accept)
	if !answered {
		r.Complete(true)
	}
}

// openUDP handles a datagram of no flow yet. Returning false has the stack
// answer that the port is unreachable.
func (sess *session) openUDP(r *udp.ForwarderRequest) bool {
	dst := destination(r.ID())
	dns := sess.isDNS(dst)
	if !dns && (!sess.udp || sess.local(dst.Addr())) {
		return false
	}
	release, ok := sess.takeFlow()
	if !ok {
		return false
	}
	// The endpoint takes the datagram, and those that follow while the exit
	// opens the flow.
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		release()
		return true // another datagram of the flow was first
	}
	c := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer release()
		defer func() { _ = c.Close() }()
		if dns {
			sess.serveDNS(c, strayDNSIdle)
			return
		}
		queued := newUDPConn(c)
		_ = sess.srv.cfg.Network.Relay(sess.ctx, sess.flow("udp", dst), func() (net.Conn, error) {
			return vpnwire.NewDatagramStream(queued), nil
		})
	}()
	return true
}

func (sess *session) flow(network string, dst netip.AddrPort) ccbserver.JobFlow {
	return ccbserver.JobFlow{Network: network, Dst: dst, UID: sess.uid, Label: sess.label}
}

// link is the stack's side of the interface.
type link struct {
	stack.NetworkDispatcher
	tun tun
	mtu uint32
}

var _ stack.LinkEndpoint = (*link)(nil)

func (l *link) deliver(p []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	l.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

// WritePackets sends what the stack sends straight to the interface, which
// drops what the job's kernel has no room for.
func (l *link) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for _, pkt := range pkts.AsSlice() {
		l.tun.write(pkt.AsSlices())
		n++
	}
	return n, nil
}

func (l *link) Attach(d stack.NetworkDispatcher) { l.NetworkDispatcher = d }
func (l *link) IsAttached() bool                 { return l.NetworkDispatcher != nil }
func (l *link) MTU() uint32                      { return l.mtu }

// Capabilities says that checksums received are good: no wire lies between
// the job's kernel, which made them, and the stack.
func (l *link) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload
}

func (*link) SetMTU(uint32)                           {}
func (*link) MaxHeaderLength() uint16                 { return 0 }
func (*link) LinkAddress() tcpip.LinkAddress          { return "" }
func (*link) SetLinkAddress(tcpip.LinkAddress)        {}
func (*link) Wait()                                   {}
func (*link) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }
func (*link) AddHeader(*stack.PacketBuffer)           {}
func (*link) ParseHeader(*stack.PacketBuffer) bool    { return true }
func (*link) Close()                                  {}
func (*link) SetOnCloseAction(func())                 {}
