package vpn

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func readNoWait(fd int, bufs [][]byte) (int, error) {
	return unix.Preadv2(fd, bufs, -1, unix.RWF_NOWAIT)
}

func writeNoWait(fd int, bufs [][]byte) error {
	_, err := unix.Pwritev2(fd, bufs, -1, unix.RWF_NOWAIT)
	return err
}

// openTun takes fd, which must be an interface that carries bare IP packets.
func openTun(fd int) (tun, error) {
	ifr, err := unix.NewIfreq("tun")
	if err != nil {
		return nil, err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, ifr); err != nil {
		return nil, fmt.Errorf("the descriptor is not a tun interface: %w", err)
	}
	const want, not = unix.IFF_TUN | unix.IFF_NO_PI, unix.IFF_TAP | unix.IFF_VNET_HDR
	if f := ifr.Uint16(); f&want != want || f&not != 0 {
		return nil, fmt.Errorf("the interface must be a tun with IFF_NO_PI and no other framing (flags %#x)", f)
	}
	return newFDTun(fd)
}

// peerUID is the user at the other end of c.
func peerUID(c syscallConner) (uint32, error) {
	var cred *unix.Ucred
	err := control(c, func(fd int) (err error) {
		cred, err = unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("finding the client's user: %w", err)
	}
	return cred.Uid, nil
}
