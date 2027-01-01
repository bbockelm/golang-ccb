// Package jobproxy is the job proxy of docs/JOB_PROXY.md: a SOCKS5 and HTTP
// CONNECT proxy on one loopback port, whose parsing runs in a confined child
// process that holds no credentials, and whose connections the broker makes.
//
// The child (RunChild) accepts and parses connections, and asks the broker
// (Supervisor) over a socket pair with the frames of this file. The broker
// checks each request against its Handler, and relays the connections the
// child hands it.
package jobproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Frame types.
const (
	FrameCheck   byte = 0x01 // child to broker: is this secret good?
	FrameConnect byte = 0x02 // child to broker: connect to host:port
	FrameHandoff byte = 0x03 // child to broker: here is the client's socket
	FrameAbandon byte = 0x04 // child to broker: the client left before its handoff
	FrameResult  byte = 0x81 // broker to child: the answer to a check or connect
)

// Protocol is what a client spoke to the proxy.
type Protocol byte

// The protocols the child parses.
const (
	ProtoSOCKS5 Protocol = 1
	ProtoHTTP   Protocol = 2
)

func (p Protocol) String() string {
	switch p {
	case ProtoSOCKS5:
		return "socks5"
	case ProtoHTTP:
		return "http"
	}
	return fmt.Sprintf("protocol %d", byte(p))
}

// Code is the broker's answer to a check or a connect.
type Code byte

// The answers.
const (
	CodeOK            Code = 0
	CodeBadCredential Code = 1
	CodeNotAllowed    Code = 2
	CodeUnreachable   Code = 3
	CodeLimited       Code = 4
	CodeFailed        Code = 5
)

func (c Code) String() string {
	switch c {
	case CodeOK:
		return "ok"
	case CodeBadCredential:
		return "bad credential"
	case CodeNotAllowed:
		return "not allowed"
	case CodeUnreachable:
		return "unreachable"
	case CodeLimited:
		return "limit reached"
	case CodeFailed:
		return "failed"
	}
	return fmt.Sprintf("code %d", byte(c))
}

// Limits of the framing.
const (
	// MaxFrame is the largest value of a frame's length field: its type and
	// body.
	MaxFrame = 8192
	// MaxSecret and MaxHost are the longest secret and host, as RFC 1929 and
	// RFC 1928 allow.
	MaxSecret = 255
	MaxHost   = 255
	// MaxEarly is the most a handoff carries of what the client sent past its
	// request.
	MaxEarly = 4096
)

// Frame is one decoded frame. Which fields mean anything depends on Type.
type Frame struct {
	Type   byte
	ID     uint32
	Proto  Protocol // connect
	Secret []byte   // check, connect
	Host   string   // connect
	Port   uint16   // connect
	Early  []byte   // handoff
	Code   Code     // result
	// Client is the address of the client the check or connect is for, as
	// the child saw it: a loopback address. The broker checks who owns it.
	Client netip.AddrPort // check, connect
}

// Request is a connect, as the broker's Handler sees it.
type Request struct {
	Proto  Protocol
	Secret []byte
	Host   string
	Port   uint16
	// Client is the client's address; the broker has checked that its
	// owner registered Secret.
	Client netip.AddrPort
}

// errFrame is a frame that breaks the rules of docs/JOB_PROXY.md §4.
var errFrame = errors.New("malformed frame")

// AppendFrame appends f, encoded, to b. It returns an error for a frame that
// DecodeFrame would refuse.
func AppendFrame(b []byte, f Frame) ([]byte, error) {
	if err := f.check(); err != nil {
		return b, err
	}
	start := len(b)
	b = append(b, 0, 0, f.Type)
	b = binary.BigEndian.AppendUint32(b, f.ID)
	switch f.Type {
	case FrameCheck:
		b = appendString(b, f.Secret)
		b = appendAddrPort(b, f.Client)
	case FrameConnect:
		b = append(b, byte(f.Proto))
		b = appendString(b, f.Secret)
		b = appendString(b, []byte(f.Host))
		b = binary.BigEndian.AppendUint16(b, f.Port)
		b = appendAddrPort(b, f.Client)
	case FrameHandoff:
		b = append(b, f.Early...)
	case FrameAbandon:
	case FrameResult:
		b = append(b, byte(f.Code))
	}
	binary.BigEndian.PutUint16(b[start:], uint16(len(b)-start-2)) //nolint:gosec // bounded by check
	return b, nil
}

// appendAddrPort appends a, whose address is 4 or 16 bytes, as its length,
// address and port.
func appendAddrPort(b []byte, a netip.AddrPort) []byte {
	addr := a.Addr().AsSlice()
	b = append(b, byte(len(addr)))
	b = append(b, addr...)
	return binary.BigEndian.AppendUint16(b, a.Port())
}

// checkClient reports whether a is a client address a frame may name.
func checkClient(a netip.AddrPort) error {
	if !a.IsValid() || !a.Addr().Unmap().IsLoopback() || a.Addr().Zone() != "" || a.Port() == 0 {
		return fmt.Errorf("%w: client %v", errFrame, a)
	}
	return nil
}

func appendString(b, s []byte) []byte {
	b = append(b, byte(len(s)))
	return append(b, s...)
}

// check reports whether f is a frame DecodeFrame would accept.
func (f Frame) check() error {
	switch f.Type {
	case FrameCheck:
		if err := checkClient(f.Client); err != nil {
			return err
		}
		return checkSecret(f.Secret)
	case FrameConnect:
		if err := checkClient(f.Client); err != nil {
			return err
		}
		if f.Proto != ProtoSOCKS5 && f.Proto != ProtoHTTP {
			return fmt.Errorf("%w: protocol %d", errFrame, f.Proto)
		}
		if err := checkSecret(f.Secret); err != nil {
			return err
		}
		if !ValidHost(f.Host) {
			return fmt.Errorf("%w: host %q", errFrame, f.Host)
		}
		if f.Port == 0 {
			return fmt.Errorf("%w: port 0", errFrame)
		}
	case FrameHandoff:
		if len(f.Early) > MaxEarly {
			return fmt.Errorf("%w: %d early bytes", errFrame, len(f.Early))
		}
	case FrameAbandon:
	case FrameResult:
		if f.Code > CodeFailed {
			return fmt.Errorf("%w: code %d", errFrame, f.Code)
		}
	default:
		return fmt.Errorf("%w: type %#x", errFrame, f.Type)
	}
	return nil
}

func checkSecret(s []byte) error {
	if len(s) == 0 || len(s) > MaxSecret {
		return fmt.Errorf("%w: secret of %d bytes", errFrame, len(s))
	}
	return nil
}

// DecodeFrame decodes the first frame in b. It returns the frame, which
// shares no memory with b, and how many bytes of b it took, or n == 0 and no error when b does not yet hold a whole
// frame. An error means the stream cannot be read further.
func DecodeFrame(b []byte) (f Frame, n int, err error) {
	if len(b) < 2 {
		return Frame{}, 0, nil
	}
	size := int(binary.BigEndian.Uint16(b))
	if size < 1 || size > MaxFrame {
		return Frame{}, 0, fmt.Errorf("%w: length %d", errFrame, size)
	}
	if len(b) < 2+size {
		return Frame{}, 0, nil
	}
	body := b[3 : 2+size]
	f.Type = b[2]
	if len(body) < 4 {
		return Frame{}, 0, fmt.Errorf("%w: no id", errFrame)
	}
	f.ID = binary.BigEndian.Uint32(body)
	r := reader{b: body[4:]}
	switch f.Type {
	case FrameCheck:
		f.Secret = r.string()
		f.Client = r.addrPort()
	case FrameConnect:
		f.Proto = Protocol(r.byte())
		f.Secret = r.string()
		f.Host = string(r.string())
		f.Port = r.uint16()
		f.Client = r.addrPort()
	case FrameHandoff:
		f.Early = r.rest()
	case FrameAbandon:
	case FrameResult:
		f.Code = Code(r.byte())
	}
	if r.bad || len(r.b) != 0 {
		return Frame{}, 0, fmt.Errorf("%w: type %#x with a body of %d bytes", errFrame, f.Type, len(body))
	}
	if err := f.check(); err != nil {
		return Frame{}, 0, err
	}
	// The frame outlives b, which its reader reuses.
	f.Secret, f.Early = bytes.Clone(f.Secret), bytes.Clone(f.Early)
	return f, 2 + size, nil
}

// reader takes fields off a body, noting when one is short.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || len(r.b) < n {
		r.bad = true
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) byte() byte {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) addrPort() netip.AddrPort {
	var a netip.Addr
	switch n := r.byte(); n {
	case 4:
		if v := r.take(4); v != nil {
			a = netip.AddrFrom4([4]byte(v))
		}
	case 16:
		if v := r.take(16); v != nil {
			a = netip.AddrFrom16([16]byte(v))
		}
	default:
		r.bad = true
	}
	return netip.AddrPortFrom(a, r.uint16())
}

func (r *reader) uint16() uint16 {
	if v := r.take(2); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}

func (r *reader) string() []byte {
	n := r.byte()
	if r.bad {
		return nil
	}
	return r.take(int(n))
}

func (r *reader) rest() []byte {
	v := r.b
	r.b = nil
	return v
}

// ValidHost reports whether h is a host the proxy passes on: an IP address
// without a zone, or a name of letters, digits, '-', '_' and '.', of at most
// MaxHost bytes, with no empty label.
func ValidHost(h string) bool {
	if h == "" || len(h) > MaxHost {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	label := 0
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c == '.':
			if label == 0 {
				return false
			}
			label = 0
			continue
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
		label++
		if label > 63 {
			return false
		}
	}
	// A name may end in the root's dot, but not be only one.
	return h != "."
}
