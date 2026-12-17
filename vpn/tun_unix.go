//go:build unix

package vpn

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// tun is the job's interface, a packet at a time.
type tun interface {
	read(p []byte) (int, error)
	// write sends the packet made of parts, or drops it: it never waits.
	write(parts [][]byte)
	Close() error
}

// fdTun is a tun's descriptor, waited on by the runtime's poller, so a session
// with nothing to read holds no thread. The client holds the same open file
// and could make it blocking again; readNoWait and writeNoWait do not depend on
// its flags.
type fdTun struct {
	f  *os.File
	rc syscall.RawConn
}

func newFDTun(fd int) (*fdTun, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("setting the interface non-blocking: %w", err)
	}
	f := os.NewFile(uintptr(fd), "tun")
	rc, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	return &fdTun{f: f, rc: rc}, nil
}

func (t *fdTun) Close() error { return t.f.Close() }

func (t *fdTun) read(p []byte) (n int, err error) {
	bufs := [][]byte{p}
	perr := t.rc.Read(func(fd uintptr) bool {
		for {
			n, err = readNoWait(int(fd), bufs)
			if err != unix.EINTR { //nolint:errorlint // a bare errno
				return err != unix.EAGAIN //nolint:errorlint // a bare errno
			}
		}
	})
	if perr != nil {
		return 0, perr
	}
	return max(n, 0), err
}

func (t *fdTun) write(parts [][]byte) {
	_ = t.rc.Write(func(fd uintptr) bool {
		_ = writeNoWait(int(fd), parts)
		return true
	})
}

type syscallConner interface {
	SyscallConn() (syscall.RawConn, error)
}

// control runs f on c's descriptor.
func control(c syscallConner, f func(fd int) error) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = f(int(fd)) }); err != nil {
		return err
	}
	return ferr
}
