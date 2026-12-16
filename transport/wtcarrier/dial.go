package wtcarrier

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// DefaultHandshakeTimeout bounds the QUIC handshake, which a path that drops
// UDP answers with silence. It is several round trips on a slow path, with a
// lost packet among them, and what a dial costs before it can fall back.
const DefaultHandshakeTimeout = 4 * time.Second

// DefaultSessionTimeout bounds the session's request once the handshake is
// done.
const DefaultSessionTimeout = 15 * time.Second

// DialConfig configures the client.
type DialConfig struct {
	// DialConfig is the WebSocket carrier's configuration, with a wts:// URL:
	// the credential, the TLS roots and the proxy settings are the same.
	// HandshakeTimeout bounds the QUIC handshake here (0 is
	// DefaultHandshakeTimeout), and ReadLimit is not used.
	wscarrier.DialConfig
	// SessionTimeout bounds the request after the handshake; 0 is
	// DefaultSessionTimeout.
	SessionTimeout time.Duration
	// Keepalive is how often a quiet connection sends something; 0 is
	// DefaultKeepalive.
	Keepalive time.Duration
	// MaxStreams is how many streams the broker may have open at once; 0 is
	// DefaultMaxStreams.
	MaxStreams int
	// ListenPacket opens the socket a connection is made from, which closes
	// with it, given "udp4" or "udp6". Nil is a UDP socket on any port.
	ListenPacket func(network string) (net.PacketConn, error)
}

// ErrProxied is a dial to an endpoint that the proxy settings send through an
// HTTP proxy, which carries no UDP.
var ErrProxied = errors.New("the HTTP proxy for this address does not carry UDP")

// Stage is how far a dial got.
type Stage int

const (
	// StageResolve: the host's address was not found.
	StageResolve Stage = iota + 1
	// StageHandshake: the QUIC handshake, TLS included, was not completed.
	StageHandshake
	// StageSession: HTTP/3 worked, and the session was not opened.
	StageSession
)

// DialError is a failed Dial.
type DialError struct {
	URL   string
	Stage Stage
	// StatusCode is the HTTP status the session's request was answered with,
	// 0 without an answer. FromBroker reports whether a carrier listener sent
	// it, and RetryAfter is a 503's Retry-After.
	StatusCode int
	FromBroker bool
	RetryAfter time.Duration
	Err        error
}

func (e *DialError) Error() string {
	switch {
	case e.StatusCode == http.StatusUnauthorized:
		return fmt.Sprintf("wtcarrier: dial %s: unauthorized (bad or missing token)", e.URL)
	case e.Stage == StageHandshake && e.Silent():
		return fmt.Sprintf("wtcarrier: dial %s: no answer over UDP: %v", e.URL, e.Err)
	case e.Stage == StageHandshake:
		return fmt.Sprintf("wtcarrier: dial %s: QUIC handshake: %v", e.URL, e.Err)
	}
	return fmt.Sprintf("wtcarrier: dial %s: %v", e.URL, e.Err)
}

func (e *DialError) Unwrap() error { return e.Err }

// Silent reports whether the dial ended without an answer, as it does when
// something drops UDP.
func (e *DialError) Silent() bool {
	var idle *quic.IdleTimeoutError
	var hs *quic.HandshakeTimeoutError
	return errors.As(e.Err, &idle) || errors.As(e.Err, &hs) || errors.Is(e.Err, context.DeadlineExceeded)
}

// Refused reports whether the far end refused the connection before the TLS
// handshake: a broker does that to a source it has locked out, or when it is
// busy.
func (e *DialError) Refused() bool {
	var te *quic.TransportError
	return errors.As(e.Err, &te) && te.Remote && te.ErrorCode == quic.ConnectionRefused
}

// BrokerRetryAfter is how long the broker asked this node to wait before
// dialing again: the Retry-After of a 503 the broker itself sent, or 0.
func (e *DialError) BrokerRetryAfter() time.Duration {
	if e.FromBroker && e.StatusCode == http.StatusServiceUnavailable {
		return e.RetryAfter
	}
	return 0
}

// FallBack reports whether err, from Dial, is a reason to try the WebSocket
// carrier: anything but an answer from the broker, which would answer the
// WebSocket in the same way.
func FallBack(err error) bool {
	if errors.Is(err, ErrProxied) {
		return true
	}
	var de *DialError
	return errors.As(err, &de) && !de.FromBroker
}

// ResolvedProxy is the proxy the settings give for the endpoint, or nil. See
// wscarrier.DialConfig.ResolvedProxy.
func (cfg DialConfig) ResolvedProxy() (*url.URL, error) {
	ws := cfg.DialConfig
	ws.URL = WebSocketURL(cfg.URL)
	return ws.ResolvedProxy()
}

// endpoint is the URL the session is asked for at, or an error if there is no
// direct way to it.
func (cfg DialConfig) endpoint() (*url.URL, error) {
	u, err := parseURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	proxy, err := cfg.ResolvedProxy()
	if err != nil {
		return nil, err
	}
	if proxy != nil {
		return nil, fmt.Errorf("wtcarrier: dial %s: %w (%s)", cfg.URL, ErrProxied, wscarrier.RouteDescription(proxy))
	}
	return u, nil
}

// Dial opens a WebTransport session to the outside CCB.
func Dial(ctx context.Context, cfg DialConfig) (*Pipe, error) {
	u, err := cfg.endpoint()
	if err != nil {
		return nil, err
	}
	hdr, err := cfg.header(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := dialQUIC(ctx, u, cfg)
	if err != nil {
		return nil, err
	}
	p, err := openSession(ctx, conn, u, hdr, cfg)
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		return nil, err
	}
	go p.watchPath(defaultHealth(cfg.keepalive()))
	return p, nil
}

// header is the session request's: the bearer token, unless there is none.
func (cfg DialConfig) header(ctx context.Context) (http.Header, error) {
	hdr := http.Header{}
	if cfg.Unauthenticated {
		return hdr, nil
	}
	token := cfg.Token
	if token == "" && cfg.TokenSource != nil {
		var err error
		if token, err = cfg.TokenSource(ctx); err != nil {
			return nil, fmt.Errorf("wtcarrier: token source: %w", err)
		}
	}
	if token != "" {
		hdr.Set("Authorization", "Bearer "+token)
	}
	return hdr, nil
}

func (cfg DialConfig) keepalive() time.Duration {
	if cfg.Keepalive > 0 {
		return cfg.Keepalive
	}
	return DefaultKeepalive
}

// Reach makes the QUIC and TLS handshakes and closes the connection. It asks
// the broker for nothing, and says whether UDP reaches it.
func Reach(ctx context.Context, cfg DialConfig) error {
	u, err := cfg.endpoint()
	if err != nil {
		return err
	}
	conn, err := dialQUIC(ctx, u, cfg)
	if err != nil {
		return err
	}
	return conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
}

// dialQUIC completes a QUIC handshake with the endpoint.
func dialQUIC(ctx context.Context, u *url.URL, cfg DialConfig) (*quic.Conn, error) {
	fail := func(stage Stage, err error) error { return &DialError{URL: cfg.URL, Stage: stage, Err: err} }
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := resolve(ctx, u)
	if err != nil {
		return nil, fail(StageResolve, err)
	}
	tc := cfg.TLS.Clone()
	if tc == nil {
		tc = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	if tc.ServerName == "" {
		tc.ServerName = u.Hostname()
	}
	tc.NextProtos = []string{http3.NextProtoH3}
	qc := quicConfig(cfg.MaxStreams)
	qc.HandshakeIdleTimeout = timeout
	// watchPath's questions keep the connection from being idle.
	qc.MaxIdleTimeout = min(max(clientIdle, 3*cfg.keepalive()), serverIdle)
	// The next address is for one that cannot be sent to at all, which is
	// known at once. Silence from one uses up the time.
	for _, a := range addrs {
		var conn *quic.Conn
		if conn, err = cfg.dialAddr(ctx, a, tc, qc); err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fail(StageHandshake, err)
}

// resolve returns the endpoint's addresses, IPv4 first.
func resolve(ctx context.Context, u *url.URL) ([]netip.AddrPort, error) {
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		return nil, fmt.Errorf("bad port %q: %w", u.Port(), err)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil {
		return nil, err
	}
	var v4, v6 []netip.AddrPort
	for _, ip := range ips {
		if ip = ip.Unmap(); ip.Is4() {
			v4 = append(v4, netip.AddrPortFrom(ip, uint16(port)))
		} else {
			v6 = append(v6, netip.AddrPortFrom(ip, uint16(port)))
		}
	}
	return append(v4, v6...), nil
}

// dialAddr makes a connection from a UDP socket of its own, which closes with
// it.
func (cfg DialConfig) dialAddr(ctx context.Context, a netip.AddrPort, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
	network := "udp6"
	if a.Addr().Is4() {
		network = "udp4"
	}
	listen := cfg.ListenPacket
	if listen == nil {
		listen = func(network string) (net.PacketConn, error) { return net.ListenUDP(network, nil) }
	}
	sock, err := listen(network)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: sock}
	closeAll := func() {
		_ = tr.Close()
		_ = sock.Close()
	}
	// Dial, not DialEarly: nothing is sent before the handshake completes.
	conn, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(a), tc, qc)
	if err != nil {
		closeAll()
		return nil, err
	}
	context.AfterFunc(conn.Context(), closeAll)
	return conn, nil
}

// openSession asks for the carrier's session on conn.
func openSession(ctx context.Context, conn *quic.Conn, u *url.URL, hdr http.Header, cfg DialConfig) (*Pipe, error) {
	timeout := cfg.SessionTimeout
	if timeout <= 0 {
		timeout = DefaultSessionTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cc, err := (&webtransport.Transport{Config: wtConfig()}).NewClientConn(conn)
	if err != nil {
		return nil, &DialError{URL: cfg.URL, Stage: StageSession, Err: err}
	}
	resp, sess, err := cc.Dial(ctx, u.String(), hdr)
	if err != nil {
		de := &DialError{URL: cfg.URL, Stage: StageSession, Err: err}
		if resp != nil {
			de.StatusCode = resp.StatusCode
			de.FromBroker = resp.Header.Get(wscarrier.MarkerHeader) == "1"
			if de.StatusCode == http.StatusServiceUnavailable {
				de.RetryAfter = wscarrier.ParseRetryAfter(resp.Header)
			}
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
		}
		return nil, de
	}
	p := newPipe(sess, conn, conn.LocalAddr(), conn.RemoteAddr(), nil)
	// The connection is for this session, and ends with it.
	context.AfterFunc(sess.Context(), func() { _ = p.conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "") })
	return p, nil
}
