//go:build unix

package vpnwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// maxMessage bounds a hello or a plan.
const maxMessage = 4 << 10

// ErrRefused is a session the broker answered and did not open.
type ErrRefused struct{ Reason string }

func (e *ErrRefused) Error() string { return "htc-ccb refused the session: " + e.Reason }

// Offer opens a session on c for the tun fd, which stays the caller's: the
// broker gets a descriptor of its own. The session lasts until c is closed.
func Offer(c *net.UnixConn, h Hello, fd int, timeout time.Duration) (Plan, error) {
	h.Version = Version
	msg, err := json.Marshal(h)
	if err != nil {
		return Plan{}, err
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	// The broker may refuse this user, and close, before it reads the hello;
	// its reason is there to read all the same.
	_, _, werr := c.WriteMsgUnix(append(msg, '\n'), unix.UnixRights(fd), nil)
	line, err := readLine(c)
	if err != nil && werr != nil {
		return Plan{}, fmt.Errorf("offering the interface to htc-ccb: %w", werr)
	}
	if err != nil {
		return Plan{}, fmt.Errorf("waiting for htc-ccb's answer: %w", err)
	}
	var p Plan
	if err := json.Unmarshal(line, &p); err != nil {
		return Plan{}, fmt.Errorf("reading htc-ccb's answer: %w", err)
	}
	if p.Error != "" {
		return Plan{}, &ErrRefused{Reason: p.Error}
	}
	if !p.Address.Addr().Is4() || !p.Gateway.Is4() || !p.DNS.Is4() || p.MTU < 1280 || p.MTU > 65535 {
		return Plan{}, fmt.Errorf("htc-ccb's answer is incomplete: %s", line)
	}
	return p, nil
}

// readLine reads one message a byte at a time, so nothing after it is lost.
func readLine(r io.Reader) ([]byte, error) {
	var line []byte
	var b [1]byte
	for len(line) < maxMessage {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		if b[0] == '\n' {
			return line, nil
		}
		line = append(line, b[0])
	}
	return nil, errors.New("the message is too long")
}

// ReadHello reads a hello from c and the descriptor that came with it, which
// the caller closes.
func ReadHello(c *net.UnixConn) (h Hello, fd int, err error) {
	fds := []int{}
	defer func() {
		// Keep one descriptor, and that only on success.
		keep := 0
		if err == nil {
			keep = 1
		}
		for _, extra := range fds[min(keep, len(fds)):] {
			_ = unix.Close(extra)
		}
	}()
	var msg []byte
	buf, oob := make([]byte, maxMessage), make([]byte, unix.CmsgSpace(4*4))
	for !bytes.HasSuffix(msg, []byte{'\n'}) {
		n, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
		fds = append(fds, receivedFDs(oob[:oobn])...)
		if err == nil && n == 0 {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return Hello{}, -1, err
		}
		if msg = append(msg, buf[:n]...); len(msg) > maxMessage {
			return Hello{}, -1, errors.New("the hello is too long")
		}
	}
	if err := json.Unmarshal(msg, &h); err != nil {
		return Hello{}, -1, fmt.Errorf("the hello is not readable: %w", err)
	}
	if len(fds) != 1 {
		return Hello{}, -1, fmt.Errorf("the hello came with %d descriptors, not 1", len(fds))
	}
	return h, fds[0], nil
}

func receivedFDs(oob []byte) []int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	var fds []int
	for i := range msgs {
		if got, err := unix.ParseUnixRights(&msgs[i]); err == nil {
			fds = append(fds, got...)
		}
	}
	return fds
}

// Answer sends p.
func Answer(c net.Conn, p Plan) error {
	msg, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = c.Write(append(msg, '\n'))
	return err
}
