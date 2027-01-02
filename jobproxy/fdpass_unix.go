//go:build unix

package jobproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// writeFrame writes b, an encoded frame, to c in one message, with fd as
// SCM_RIGHTS unless it is -1. The descriptor rides with the frame's first
// byte, so it reaches the broker no later than the frame does.
func writeFrame(c *net.UnixConn, b []byte, fd int) error {
	var oob []byte
	if fd >= 0 {
		oob = unix.UnixRights(fd)
	}
	n, _, err := c.WriteMsgUnix(b, oob, nil)
	if err != nil {
		return err
	}
	if n < len(b) {
		_, err = c.Write(b[n:])
	}
	return err
}

// frameReader reads frames and the descriptors that come with them.
type frameReader struct {
	c   *net.UnixConn
	buf []byte
	tmp []byte
	oob []byte
	fds []int // received and not yet claimed, in order
}

// maxQueuedFDs bounds the descriptors received ahead of their frames.
const maxQueuedFDs = 16

func newFrameReader(c *net.UnixConn) *frameReader {
	return &frameReader{c: c, tmp: make([]byte, 16<<10), oob: make([]byte, unix.CmsgSpace(4*maxQueuedFDs))}
}

// next returns the next frame, and for a handoff the descriptor that came
// with it.
func (r *frameReader) next() (Frame, int, error) {
	for {
		f, n, err := DecodeFrame(r.buf)
		if err != nil {
			return Frame{}, -1, err
		}
		if n > 0 {
			r.buf = r.buf[:copy(r.buf, r.buf[n:])]
			if f.Type != FrameHandoff {
				return f, -1, nil
			}
			if len(r.fds) == 0 {
				return Frame{}, -1, fmt.Errorf("%w: a handoff without a socket", errFrame)
			}
			fd := r.fds[0]
			r.fds = r.fds[1:]
			return f, fd, nil
		}
		// What is left is the start of one frame, which DecodeFrame has
		// checked is at most 2+MaxFrame bytes long.
		if len(r.buf) >= 2+MaxFrame {
			return Frame{}, -1, fmt.Errorf("%w: %d bytes without a frame", errFrame, len(r.buf))
		}
		if err := r.fill(); err != nil {
			return Frame{}, -1, err
		}
	}
}

func (r *frameReader) fill() error {
	raw, err := r.c.SyscallConn()
	if err != nil {
		return err
	}
	var n, oobn, flags int
	var rerr, perr error
	err = raw.Read(func(fd uintptr) bool {
		// As the net package does: no process may be started between
		// receiving descriptors and marking them close-on-exec, where the
		// kernel does not do it as it delivers them.
		syscall.ForkLock.RLock()
		defer syscall.ForkLock.RUnlock()
		n, oobn, flags, _, rerr = unix.Recvmsg(int(fd), r.tmp, r.oob, recvFlags) //nolint:gosec // a descriptor
		if errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EINTR) {
			return false
		}
		if rerr == nil && oobn > 0 {
			perr = r.takeRights(r.oob[:oobn])
		}
		return true
	})
	if err == nil {
		err = rerr
	}
	if perr != nil {
		return perr
	}
	if err == nil && flags&unix.MSG_CTRUNC != 0 {
		return errors.New("descriptors were dropped from a message")
	}
	n = max(n, 0)
	r.buf = append(r.buf, r.tmp[:n]...)
	if err != nil {
		return err
	}
	if n == 0 && oobn <= 0 {
		return net.ErrClosed
	}
	return nil
}

func (r *frameReader) takeRights(oob []byte) error {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		// The kernel installed whatever descriptors the buffer names.
		closeRights(oob)
		return err
	}
	for _, m := range msgs {
		fds, err := unix.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			syscall.CloseOnExec(fd)
		}
		r.fds = append(r.fds, fds...)
	}
	if len(r.fds) > maxQueuedFDs {
		return fmt.Errorf("%w: %d sockets ahead of their frames", errFrame, len(r.fds))
	}
	return nil
}

// closeRights closes the descriptors in every SCM_RIGHTS message in oob it
// can read, for a buffer ParseSocketControlMessage refuses: it stops at the
// first header that does not fit, and takes the descriptors from a message
// cut short.
func closeRights(oob []byte) {
	for len(oob) >= unix.SizeofCmsghdr {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		n := int(h.Len) //nolint:gosec // bounded below
		if n < unix.SizeofCmsghdr {
			return
		}
		data := oob[unix.CmsgLen(0):min(n, len(oob))]
		if h.Level == unix.SOL_SOCKET && h.Type == unix.SCM_RIGHTS {
			for len(data) >= 4 {
				_ = unix.Close(int(int32(binary.NativeEndian.Uint32(data)))) //nolint:gosec // a descriptor
				data = data[4:]
			}
		}
		if n > len(oob) {
			return
		}
		oob = oob[min(unix.CmsgSpace(n-unix.CmsgLen(0)), len(oob)):]
	}
}

// close closes the descriptors no frame claimed.
func (r *frameReader) close() {
	for _, fd := range r.fds {
		_ = unix.Close(fd)
	}
	r.fds = nil
}

// newSocketPair makes the socket pair between the broker and a child: the
// broker's end as a connection, and the child's as a file to pass it.
func newSocketPair() (*net.UnixConn, *os.File, error) {
	// As the net package does: no process may be started between making
	// the descriptors and marking them close-on-exec.
	syscall.ForkLock.RLock()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	mine := os.NewFile(uintptr(fds[0]), "job-proxy-broker")
	defer func() { _ = mine.Close() }()
	c, err := net.FileConn(mine)
	if err != nil {
		_ = unix.Close(fds[1])
		return nil, nil, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		_ = unix.Close(fds[1])
		return nil, nil, fmt.Errorf("the socket pair is a %T", c)
	}
	return uc, os.NewFile(uintptr(fds[1]), "job-proxy-child"), nil
}
