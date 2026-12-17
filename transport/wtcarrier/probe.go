package wtcarrier

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// The stages of Probe, in the order a dial crosses them.
const (
	// StageUDP is the QUIC handshake, TLS included: UDP reaches something
	// that speaks HTTP/3, and its answers come back.
	StageUDP wscarrier.Stage = "udp-quic"
	// StageWebTransport is the authenticated session on the carrier path.
	StageWebTransport wscarrier.Stage = "webtransport"
	// StageFullSize is a datagram that fills a packet, and one that does in
	// answer.
	StageFullSize wscarrier.Stage = "udp-full-size"
)

// probeTries is how many times the last stage asks, probeWait apart.
const (
	probeTries = 4
	probeWait  = time.Second
)

// Probe checks, stage by stage, whether cfg could establish a carrier. Like
// wscarrier.Probe it opens its own connection and closes it.
func Probe(ctx context.Context, cfg DialConfig) []wscarrier.StageResult {
	st := wscarrier.StageResult{Stage: StageUDP}
	u, err := cfg.endpoint()
	if err != nil {
		st.Err = err
		if errors.Is(err, ErrProxied) {
			st.Advice = "a node that reaches the Internet only through an HTTP proxy cannot use WebTransport; if this node can send UDP itself, set CCB_CARRIER_PROXY = none or add the broker to NO_PROXY"
		}
		return []wscarrier.StageResult{st}
	}
	start := time.Now()
	conn, err := dialQUIC(ctx, u, cfg)
	st.Elapsed = time.Since(start)
	if err != nil {
		st.Err, st.Advice = err, handshakeAdvice(err, u.Port())
		return []wscarrier.StageResult{st}
	}
	defer func() { _ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "") }()
	st.Detail = fmt.Sprintf("HTTP/3 with %s over UDP, round trip %s, key exchange %s", conn.RemoteAddr(),
		conn.ConnectionStats().MinRTT.Round(100*time.Microsecond), conn.ConnectionState().TLS.CurveID)
	out := []wscarrier.StageResult{st}

	st = wscarrier.StageResult{Stage: StageWebTransport}
	hdr, err := cfg.header(ctx)
	if err != nil {
		st.Err = err
		return append(out, st)
	}
	start = time.Now()
	p, err := openSession(ctx, conn, u, hdr, cfg)
	st.Elapsed = time.Since(start)
	if err != nil {
		st.Err, st.Advice = err, sessionAdvice(err)
		return append(out, st)
	}
	defer func() { _ = p.Close() }()
	st.Detail = "session accepted and authenticated"
	out = append(out, st)

	st = wscarrier.StageResult{Stage: StageFullSize}
	start = time.Now()
	st.Detail, st.Err = p.probeFullSize(ctx)
	st.Elapsed = time.Since(start)
	if st.Err != nil {
		st.Advice = "small packets pass and large ones do not: something on the path (a tunnel, a VPN) carries less than 1280 bytes of UDP at a time, and the carrier would give WebTransport up"
	}
	return append(out, st)
}

func handshakeAdvice(err error, port string) string {
	var de *DialError
	var cert x509.UnknownAuthorityError
	var host x509.HostnameError
	switch {
	case errors.As(err, &cert), errors.As(err, &host):
		return "UDP gets through, and the certificate does not verify; check CCB_CARRIER_CA_FILE and the host name"
	case !errors.As(err, &de):
		return ""
	case de.Stage == StageResolve:
		return "the broker's name does not resolve here"
	case de.Refused():
		return "UDP gets through, and the broker refused the connection: it has locked this address out, or it is busy"
	case de.Silent():
		return "nothing answered on UDP port " + port + ": a firewall between this node and the broker drops it, or the broker does not serve WebTransport (CCB_CARRIER_WEBTRANSPORT)"
	}
	return "UDP could not be sent, or something that is not the broker's HTTP/3 answered"
}

func sessionAdvice(err error) string {
	var de *DialError
	if !errors.As(err, &de) {
		return ""
	}
	switch {
	case de.StatusCode == http.StatusUnauthorized:
		return "the broker rejected the bearer token; check CCB_CARRIER_TOKEN (or token discovery) and that the broker trusts its issuer"
	case de.StatusCode == http.StatusServiceUnavailable && de.FromBroker:
		return "the broker is at a limit, or has locked this address out; it said when to try again"
	case de.StatusCode != 0 && !de.FromBroker:
		return "HTTP/3 works, and something other than the broker answered: a web server that does not pass WebTransport, or a path that is not the one in CCB_CARRIER_LISTEN"
	}
	return "HTTP/3 works, and the session was not opened"
}

// probeFullSize asks with a full packet until one answer arrives.
func (p *Pipe) probeFullSize(ctx context.Context) (string, error) {
	for try := range probeTries {
		if err := sendFull(p.sess, probeAsk, uint64(try)); err != nil {
			return "", err
		}
		wait, cancel := context.WithTimeout(ctx, probeWait)
		b, err := p.sess.ReceiveDatagram(wait)
		cancel()
		if err == nil {
			return fmt.Sprintf("a datagram filling a packet was answered with one of %d bytes", len(b)), nil
		}
		if ctx.Err() != nil || p.sess.Context().Err() != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("no answer to %d datagrams that fill a packet", probeTries)
}
