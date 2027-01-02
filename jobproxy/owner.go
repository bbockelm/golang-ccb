package jobproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// OwnerFunc returns the user id that owns the TCP socket whose local address
// is client and whose peer is server: on this host, the client end of a
// connection to the proxy. An error means the owner is not known, which the
// broker takes as a refusal.
type OwnerFunc func(client, server netip.AddrPort) (uid int, err error)

// ErrNoOwnerLookup reports that this platform has no way to find the account
// that owns a connection.
var ErrNoOwnerLookup = errors.New("jobproxy: no way to find a connection's owner on this platform")

// errOwner is an owner lookup that found no single answer.
var errOwner = errors.New("connection owner")

// Records of the pcblist_n sysctl on macOS (xnu bsd/netinet/in_pcb.h and
// bsd/sys/socketvar.h, under #pragma pack(4)).
const (
	xinpgenLen   = 24    // struct xinpgen
	xsoSocket    = 0x001 // struct xsocket_n
	xsoInpcb     = 0x010 // struct xinpcb_n
	xinpcbNLen   = 80    // through inp_dependladdr
	xsocketNLen  = 68    // through so_uid
	inpIPv4      = 0x1   // inp_vflag
	inpIPv6      = 0x2
	ipprotoTCP   = 6
	pcbMaxRecord = 1 << 16
)

// pcbOwner finds, in buf, the contents of net.inet.tcp.pcblist_n, the socket
// whose local address is client and foreign address server, and returns its
// so_uid. It joins each xinpcb_n to its xsocket_n by the pcb's address,
// which both carry. Anything it does not understand, a record out of bounds,
// no match or more than one, is an error.
func pcbOwner(buf []byte, client, server netip.AddrPort) (int, error) {
	le := binary.LittleEndian
	if len(buf) < xinpgenLen || le.Uint32(buf) != xinpgenLen {
		return 0, fmt.Errorf("%w: pcblist_n has no header", errOwner)
	}
	client, server = unmapAP(client), unmapAP(server)
	var pcbs []uint64             // xi_inpp of the matching xinpcb_n
	uids := map[uint64][]uint32{} // so_pcb -> so_uid of TCP sockets
	off := xinpgenLen
	for {
		rest := len(buf) - off
		if rest == xinpgenLen && le.Uint32(buf[off:]) == xinpgenLen {
			break // the trailing xinpgen
		}
		if rest < 8 {
			return 0, fmt.Errorf("%w: pcblist_n ends inside a record", errOwner)
		}
		n := int(le.Uint32(buf[off:]))
		kind := le.Uint32(buf[off+4:])
		if n < 8 || n > pcbMaxRecord || n > rest {
			return 0, fmt.Errorf("%w: a pcblist_n record of %d bytes", errOwner, n)
		}
		r := buf[off : off+n]
		switch kind {
		case xsoInpcb:
			if n < xinpcbNLen {
				return 0, fmt.Errorf("%w: an xinpcb_n of %d bytes", errOwner, n)
			}
			fport, lport := binary.BigEndian.Uint16(r[16:]), binary.BigEndian.Uint16(r[18:])
			var faddr, laddr netip.Addr
			switch vflag := r[44]; {
			case vflag&inpIPv4 != 0:
				faddr, laddr = netip.AddrFrom4([4]byte(r[60:64])), netip.AddrFrom4([4]byte(r[76:80]))
			case vflag&inpIPv6 != 0:
				faddr, laddr = netip.AddrFrom16([16]byte(r[48:64])).Unmap(), netip.AddrFrom16([16]byte(r[64:80])).Unmap()
			default:
				off += (n + 7) &^ 7
				continue
			}
			if netip.AddrPortFrom(laddr, lport) == client && netip.AddrPortFrom(faddr, fport) == server {
				pcbs = append(pcbs, le.Uint64(r[8:]))
			}
		case xsoSocket:
			if n < xsocketNLen {
				return 0, fmt.Errorf("%w: an xsocket_n of %d bytes", errOwner, n)
			}
			if int32(le.Uint32(r[36:])) == ipprotoTCP { //nolint:gosec // a protocol number
				pcb := le.Uint64(r[28:])
				uids[pcb] = append(uids[pcb], le.Uint32(r[64:]))
			}
		}
		off += (n + 7) &^ 7
		if off > len(buf) {
			return 0, fmt.Errorf("%w: pcblist_n ends inside a record", errOwner)
		}
	}
	if len(pcbs) != 1 {
		return 0, fmt.Errorf("%w: %d sockets from %v to %v", errOwner, len(pcbs), client, server)
	}
	if u := uids[pcbs[0]]; len(u) == 1 {
		return ownerUID(u[0])
	}
	return 0, fmt.Errorf("%w: the socket from %v to %v has %d socket records", errOwner, client, server, len(uids[pcbs[0]]))
}

// Layouts of sock_diag (linux/inet_diag.h).
const (
	inetDiagReqLen = 56 // struct inet_diag_req_v2
	inetDiagMsgLen = 72 // struct inet_diag_msg
)

// inetDiagRequest is the inet_diag_req_v2 that asks for the one TCP socket
// whose local address is client and whose peer is server.
func inetDiagRequest(client, server netip.AddrPort, family byte) []byte {
	b := make([]byte, inetDiagReqLen)
	b[0], b[1] = family, ipprotoTCP
	binary.NativeEndian.PutUint32(b[4:], 0xffffffff) // every state
	id := b[8:]
	binary.BigEndian.PutUint16(id[0:], client.Port())
	binary.BigEndian.PutUint16(id[2:], server.Port())
	putDiagAddr(id[4:20], client.Addr(), family)
	putDiagAddr(id[20:36], server.Addr(), family)
	for i := 40; i < 48; i++ {
		id[i] = 0xff // INET_DIAG_NOCOOKIE
	}
	return b
}

func putDiagAddr(dst []byte, a netip.Addr, family byte) {
	if family == afINET {
		v4 := a.Unmap().As4()
		copy(dst, v4[:])
		return
	}
	v6 := a.As16()
	copy(dst, v6[:])
}

// afINET and afINET6 are the Linux address families.
const (
	afINET  = 2
	afINET6 = 10
)

// inetDiagOwner reads idiag_uid from an inet_diag_msg, after checking that
// it is the socket asked for.
func inetDiagOwner(msg []byte, client, server netip.AddrPort) (int, error) {
	if len(msg) < inetDiagMsgLen {
		return 0, fmt.Errorf("%w: an inet_diag_msg of %d bytes", errOwner, len(msg))
	}
	id := msg[4:52]
	var src, dst netip.Addr
	switch msg[0] {
	case afINET:
		src, dst = netip.AddrFrom4([4]byte(id[4:8])), netip.AddrFrom4([4]byte(id[20:24]))
	case afINET6:
		src, dst = netip.AddrFrom16([16]byte(id[4:20])).Unmap(), netip.AddrFrom16([16]byte(id[20:36])).Unmap()
	default:
		return 0, fmt.Errorf("%w: family %d", errOwner, msg[0])
	}
	got := [2]netip.AddrPort{
		netip.AddrPortFrom(src, binary.BigEndian.Uint16(id[0:])),
		netip.AddrPortFrom(dst, binary.BigEndian.Uint16(id[2:])),
	}
	if got != [2]netip.AddrPort{unmapAP(client), unmapAP(server)} {
		return 0, fmt.Errorf("%w: asked for %v to %v, told of %v to %v", errOwner, client, server, got[0], got[1])
	}
	// Only an established connection is a client's: a socket in another
	// state, such as a TIME_WAIT remnant (reported as root's), is not.
	if msg[1] != tcpEstablished {
		return 0, fmt.Errorf("%w: the socket from %v to %v is in TCP state %d", errOwner, client, server, msg[1])
	}
	return ownerUID(binary.NativeEndian.Uint32(msg[64:]))
}

// tcpEstablished is TCP_ESTABLISHED, idiag_state of an established socket.
const tcpEstablished = 1

// ownerUID refuses root as a client's owner: a job never runs as root, and
// sockets the kernel holds for no process are reported as root's.
func ownerUID(uid uint32) (int, error) {
	if uid == 0 {
		return 0, fmt.Errorf("%w: the socket is root's", errOwner)
	}
	return int(uid), nil
}

func unmapAP(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}
