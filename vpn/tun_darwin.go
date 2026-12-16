package vpn

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// Only Linux has the interfaces this package serves. The rest builds and runs
// here for its tests, over a socket pair.

func readNoWait(fd int, bufs [][]byte) (int, error) { return unix.Read(fd, bufs[0]) }

func writeNoWait(fd int, bufs [][]byte) error {
	_, err := unix.Writev(fd, bufs)
	return err
}

func openTun(int) (tun, error) { return nil, errors.New("jobs' networks need Linux") }

func peerUID(c syscallConner) (uint32, error) {
	var cred *unix.Xucred
	err := control(c, func(fd int) (err error) {
		cred, err = unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("finding the client's user: %w", err)
	}
	return cred.Uid, nil
}
