//go:build unix

package vpnwire

import (
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func unixPair(t *testing.T) (a, b *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var cs [2]*net.UnixConn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		cs[i] = c.(*net.UnixConn)
		t.Cleanup(func() { _ = c.Close() })
	}
	return cs[0], cs[1]
}

// The descriptor a hello brings is closed on exec, so that nothing the broker
// starts, such as a carrier's command, has the job's interface.
func TestHelloDescriptorClosedOnExec(t *testing.T) {
	client, broker := unixPair(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = r.Close(), w.Close() }()
	go func() { _, _ = Offer(client, Hello{}, int(r.Fd()), 10*time.Second) }()
	_, fd, err := ReadHello(broker)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Error("the descriptor received is not closed on exec")
	}
}
