//go:build linux

package jobproxy

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

var diagSeq atomic.Uint32

// SocketOwner asks sock_diag (NETLINK_SOCK_DIAG) for the one TCP socket with
// the addresses given, and returns its idiag_uid. Any user may ask.
func SocketOwner(client, server netip.AddrPort) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return 0, fmt.Errorf("%w: sock_diag: %v", errOwner, err) //nolint:errorlint // one wrapped error
	}
	defer func() { _ = unix.Close(fd) }()
	tv := unix.Timeval{Sec: 2}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	family := byte(afINET)
	if client.Addr().Is6() && !client.Addr().Is4In6() {
		family = afINET6
	}
	seq := diagSeq.Add(1)
	body := inetDiagRequest(client, server, family)
	req := make([]byte, unix.NLMSG_HDRLEN, unix.NLMSG_HDRLEN+len(body))
	ne := binary.NativeEndian
	ne.PutUint32(req[0:], uint32(unix.NLMSG_HDRLEN+len(body))) //nolint:gosec // small
	ne.PutUint16(req[4:], unix.SOCK_DIAG_BY_FAMILY)
	ne.PutUint16(req[6:], unix.NLM_F_REQUEST)
	ne.PutUint32(req[8:], seq)
	req = append(req, body...)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, fmt.Errorf("%w: sock_diag: %v", errOwner, err) //nolint:errorlint // one wrapped error
	}
	buf := make([]byte, 8192)
	for {
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return 0, fmt.Errorf("%w: sock_diag: %v", errOwner, err) //nolint:errorlint // one wrapped error
		}
		if nl, ok := from.(*unix.SockaddrNetlink); !ok || nl.Pid != 0 {
			continue // only the kernel answers
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return 0, fmt.Errorf("%w: sock_diag: %v", errOwner, err) //nolint:errorlint // one wrapped error
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue
			}
			switch m.Header.Type {
			case unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return 0, fmt.Errorf("%w: a short sock_diag error", errOwner)
				}
				if e := int32(ne.Uint32(m.Data)); e != 0 { //nolint:gosec // an errno
					return 0, fmt.Errorf("%w: sock_diag: %v", errOwner, syscall.Errno(-e)) //nolint:errorlint // one wrapped error
				}
				return 0, fmt.Errorf("%w: sock_diag found no socket", errOwner)
			case unix.SOCK_DIAG_BY_FAMILY:
				return inetDiagOwner(m.Data, client, server)
			}
		}
	}
}

// socketOwner is this platform's lookup.
var socketOwner OwnerFunc = SocketOwner
