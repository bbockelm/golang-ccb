//go:build unix

package jobproxy

import (
	"io"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// When the control messages cannot be parsed, the descriptors in them are
// closed rather than left open in the broker.
func TestUnparsableRightsAreClosed(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	fd, err := unix.Dup(int(w.Fd())) //nolint:gosec // a descriptor
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	oob := unix.UnixRights(fd)
	// A second header whose length runs past the buffer.
	bad := make([]byte, unix.CmsgSpace(0))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&bad[0]))
	h.Level, h.Type = unix.SOL_SOCKET, unix.SCM_RIGHTS
	h.SetLen(1 << 10)
	oob = append(oob, bad...)
	fr := &frameReader{}
	if err := fr.takeRights(oob); err == nil {
		t.Fatal("the buffer was parsed")
	}
	if len(fr.fds) != 0 {
		t.Errorf("descriptors %v were queued", fr.fds)
	}
	// With the only write end closed, the read end sees the end of file.
	_ = r.SetReadDeadline(time.Now().Add(10 * time.Second))
	if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Errorf("the descriptor was left open: %d, %v", n, err)
	}
}
