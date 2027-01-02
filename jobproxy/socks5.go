package jobproxy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// asker is how a parser asks the broker about a request: whether a secret is
// good, and to connect. The child implements it over the socket pair.
type asker interface {
	check(secret []byte) Code
	connect(r Request) Code
}

// SOCKS5 constants (RFC 1928, RFC 1929).
const (
	socksVersion    = 0x05
	socksAuthUser   = 0x02 // username/password
	socksNoMethod   = 0xff
	socksUserPassV1 = 0x01
	socksCmdConnect = 0x01
	socksAtypIPv4   = 0x01
	socksAtypDomain = 0x03
	socksAtypIPv6   = 0x04

	socksSucceeded        = 0x00
	socksGeneralFailure   = 0x01
	socksNotAllowed       = 0x02
	socksHostUnreachable  = 0x04
	socksCmdNotSupported  = 0x07
	socksAtypNotSupported = 0x08
)

// errRefused is a request the parser answered with a refusal.
var errRefused = errors.New("request refused")

// serveSOCKS5 reads a SOCKS5 greeting, username/password authentication and a
// CONNECT request from br, answering on w and asking ask. ok reports that the
// broker connected; err is then nil if the success reply was written, and the
// connection is the broker's to take. It reads no further than the request.
func serveSOCKS5(br *bufio.Reader, w io.Writer, ask asker) (ok bool, err error) {
	if err := socksGreeting(br, w); err != nil {
		return false, err
	}
	secret, err := socksUserPass(br)
	if err != nil {
		return false, err
	}
	status := byte(0)
	if ask.check(secret) != CodeOK {
		status = 1
	}
	if _, err := w.Write([]byte{socksUserPassV1, status}); err != nil {
		return false, err
	}
	if status != 0 {
		return false, fmt.Errorf("%w: bad credential", errRefused)
	}
	req, rep, err := socksRequest(br)
	if err != nil {
		if rep != 0 {
			_ = socksReply(w, rep)
		}
		return false, err
	}
	if br.Buffered() > MaxEarly {
		_ = socksReply(w, socksGeneralFailure)
		return false, fmt.Errorf("%w: %d bytes sent before the reply", errRefused, br.Buffered())
	}
	req.Secret = secret
	code := ask.connect(req)
	if code != CodeOK {
		_ = socksReply(w, socksCode(code))
		return false, fmt.Errorf("%w: %v", errRefused, code)
	}
	return true, socksReply(w, socksSucceeded)
}

// socksGreeting reads the client's methods and chooses username/password, or
// refuses every method.
func socksGreeting(br *bufio.Reader, w io.Writer) error {
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return err
	}
	if head[0] != socksVersion || head[1] == 0 {
		return fmt.Errorf("not a SOCKS5 greeting")
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return err
	}
	for _, m := range methods {
		if m == socksAuthUser {
			_, err := w.Write([]byte{socksVersion, socksAuthUser})
			return err
		}
	}
	_, _ = w.Write([]byte{socksVersion, socksNoMethod})
	return fmt.Errorf("%w: the client does not offer username/password authentication", errRefused)
}

// socksUserPass reads RFC 1929's request and returns the password.
func socksUserPass(br *bufio.Reader) ([]byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return nil, err
	}
	if head[0] != socksUserPassV1 {
		return nil, fmt.Errorf("not an RFC 1929 request")
	}
	// The username is not checked, and may be empty though RFC 1929 says
	// otherwise: a client given only a password sends none.
	if _, err := br.Discard(int(head[1])); err != nil {
		return nil, err
	}
	n, err := br.ReadByte()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, fmt.Errorf("an empty password")
	}
	secret := make([]byte, n)
	if _, err := io.ReadFull(br, secret); err != nil {
		return nil, err
	}
	return secret, nil
}

// socksRequest reads a request. A request that is refused comes back with
// the reply to send, or 0 to send none.
func socksRequest(br *bufio.Reader) (Request, byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return Request{}, 0, err
	}
	if head[0] != socksVersion {
		return Request{}, socksGeneralFailure, fmt.Errorf("not a SOCKS5 request")
	}
	if head[1] != socksCmdConnect {
		return Request{}, socksCmdNotSupported, fmt.Errorf("%w: command %d is not CONNECT", errRefused, head[1])
	}
	r := Request{Proto: ProtoSOCKS5}
	switch head[3] {
	case socksAtypIPv4:
		var a [4]byte
		if _, err := io.ReadFull(br, a[:]); err != nil {
			return Request{}, 0, err
		}
		r.Host = netip.AddrFrom4(a).String()
	case socksAtypIPv6:
		var a [16]byte
		if _, err := io.ReadFull(br, a[:]); err != nil {
			return Request{}, 0, err
		}
		r.Host = netip.AddrFrom16(a).Unmap().String()
	case socksAtypDomain:
		n, err := br.ReadByte()
		if err != nil {
			return Request{}, 0, err
		}
		name := make([]byte, n)
		if _, err := io.ReadFull(br, name); err != nil {
			return Request{}, 0, err
		}
		r.Host = string(name)
	default:
		return Request{}, socksAtypNotSupported, fmt.Errorf("%w: address type %d", errRefused, head[3])
	}
	var port [2]byte
	if _, err := io.ReadFull(br, port[:]); err != nil {
		return Request{}, 0, err
	}
	r.Port = binary.BigEndian.Uint16(port[:])
	if !ValidHost(r.Host) || r.Port == 0 {
		return Request{}, socksNotAllowed, fmt.Errorf("%w: destination %q port %d", errRefused, r.Host, r.Port)
	}
	return r, 0, nil
}

// socksReply writes a reply whose bound address is 0.0.0.0:0.
func socksReply(w io.Writer, rep byte) error {
	_, err := w.Write([]byte{socksVersion, rep, 0, socksAtypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// socksCode is the reply for the broker's answer to a connect.
func socksCode(c Code) byte {
	switch c {
	case CodeOK:
		return socksSucceeded
	case CodeNotAllowed, CodeBadCredential:
		return socksNotAllowed
	case CodeUnreachable:
		return socksHostUnreachable
	}
	return socksGeneralFailure
}
