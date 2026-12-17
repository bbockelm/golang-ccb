// Package wtcarrier carries a broker's tunnel over WebTransport: HTTP/3 over
// QUIC, on UDP. The client opens one WebTransport session per QUIC connection
// with a CONNECT to the same path as the WebSocket carrier, and every logical
// connection is a QUIC stream of its own, so a packet lost from one flow does
// not hold up another.
//
// Serve admits sessions through the WebSocket listener's own Admission, so
// the two carriers share one credential check and one set of limits. Dial is
// the client. Both give a Pipe, which is a carrier.StreamPipe.
package wtcarrier

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/webtransport-go"
)

// Scheme is the URL scheme of the carrier. There is no form without TLS.
const Scheme = "wts"

const (
	// DefaultMaxStreams is how many streams a peer may hold open at once over
	// one session. QUIC fixes the number when the connection is made, before
	// the peer is known, and a peer can open all of them with one packet, so
	// it bounds what a connection costs (streamCost) before it is authorized.
	DefaultMaxStreams = 512
	// DefaultKeepalive is how often a quiet client sends something. NAT
	// tables and firewalls commonly forget a UDP flow after 30 seconds, which
	// is sooner than they forget a TCP connection.
	DefaultKeepalive = 15 * time.Second

	// streamWindow is what a peer may send on a stream ahead of the reader at
	// first, and maxStreamWindow what that grows to on a stream that is read
	// as fast as it arrives. One flow moves at most a window per round trip.
	streamWindow    = 256 << 10
	maxStreamWindow = 8 << 20
	// connWindow is what a peer may send on all streams together ahead of
	// their readers. It counts streams nobody is reading, so a small one would
	// let a few stalled flows stop every other one.
	connWindow = 1 << 30

	// clientIdle is how long a connection lives without hearing from the
	// peer. The shorter of the two ends' counts, so the client's does: the
	// server's is for a client that sets none.
	clientIdle = 45 * time.Second
	serverIdle = 2 * time.Minute

	// extraStreams are the request streams HTTP/3 uses beside the flows.
	extraStreams = 4
	// uniStreams are the peer's unidirectional streams: HTTP/3's control
	// stream and QPACK's two. Nothing else here uses one.
	uniStreams = 8
)

// streamCost is about what a stream the peer has opened costs before anything
// is read from it, in bytes.
const streamCost = 8 << 10

// errStreamsOnly is what a Pipe answers to being used as a byte pipe.
var errStreamsOnly = errors.New("wtcarrier: a WebTransport pipe carries streams, not bytes")

// Codes a session or a connection is closed with.
const (
	codeClosed     = 0 // closed by the application
	codeBrokenPath = 1 // the path stopped carrying full-size packets
	codeAborted    = 2 // of a stream: see carrier.Aborter
)

// wtConfig asks for no WebTransport flow control, which sessions sharing a
// connection need and this package has none of: QUIC's own applies.
func wtConfig() *webtransport.Config { return &webtransport.Config{} }

// quicConfig is what both ends' QUIC settings have in common.
func quicConfig(maxStreams int) *quic.Config {
	if maxStreams <= 0 {
		maxStreams = DefaultMaxStreams
	}
	return &quic.Config{
		MaxIncomingStreams:             int64(maxStreams) + extraStreams,
		MaxIncomingUniStreams:          uniStreams,
		InitialStreamReceiveWindow:     streamWindow,
		MaxStreamReceiveWindow:         maxStreamWindow,
		InitialConnectionReceiveWindow: connWindow,
		MaxConnectionReceiveWindow:     connWindow,
		// What WebTransport requires.
		EnableDatagrams:                  true,
		EnableStreamResetPartialDelivery: true,
		RequireStreamCreditRelease:       true,
	}
}

// parseURL checks a carrier URL and returns it as the https URL the CONNECT
// is sent to, with a port.
func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("wtcarrier: bad URL %q: %w", raw, err)
	}
	if u.Scheme != Scheme {
		return nil, fmt.Errorf("wtcarrier: unsupported URL scheme %q in %q", u.Scheme, raw)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("wtcarrier: no host in %q", raw)
	}
	u.Scheme = "https"
	if u.Port() == "" {
		u.Host += ":443"
	}
	return u, nil
}

// WebSocketURL is a WebTransport carrier URL spelled for the WebSocket
// carrier, which the broker serves at the same host, port and path.
func WebSocketURL(raw string) string {
	if rest, ok := strings.CutPrefix(raw, Scheme+"://"); ok {
		return "wss://" + rest
	}
	return raw
}
