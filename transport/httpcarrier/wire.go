// Package httpcarrier carries a CCB tunnel over ordinary HTTPS requests: one
// reliable byte pipe built from POST exchanges, with yamux on top as on every
// other carrier. Every exchange is a complete request and a complete response,
// so it crosses anything that forwards HTTPS -- including a TLS-intercepting
// proxy that will not pass a WebSocket upgrade, an ingress that strips Upgrade,
// a proxy that buffers responses, a plain-HTTP forward proxy with no CONNECT,
// and HTTP/2-only paths.
//
// The client keeps at most two requests in flight: a poll, which the server
// holds until it has data for the client or the hold time runs out, and a
// sender, which carries the client's data and is answered at once. Downstream
// data travels only in poll responses. Both directions are byte-offset
// addressed, so any request may be repeated after a failure that left its fate
// unknown: duplicates are trimmed and a lost response is sent again by the next
// poll. Each direction has a window, which bounds what either side buffers for
// retransmission.
//
// Bodies are sequences of transport/frame frames, and control data travels in
// them rather than in query strings. The session ID is in the path,
// <base>/<id>; each session also has a key, sent with every request after the
// SYN in KeyHeader and in a KEY frame leading the body.
//
// The server side is a handler mounted on the WebSocket carrier's listener
// (wscarrier.ListenConfig.Mount), so both carriers share one port, one session
// limit and one credential check. See docs/TRANSPORTS.md.
package httpcarrier

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/bbockelm/golang-ccb/transport/frame"
)

// protocolVersion is exchanged in SYN. A peer speaking a higher version is
// expected to stay compatible with a lower one.
const protocolVersion uint16 = 1

const (
	// DefaultWindow is each direction's flow-control window: the most data
	// either side holds unacknowledged, and so the bound on its retransmit
	// buffer.
	DefaultWindow = 8 << 20
	// DefaultHold is how long the server holds a poll that has nothing to
	// return. It is below the 30-60 s idle timeouts of common load balancers.
	DefaultHold = 25 * time.Second
	// DefaultGrace is how long transient request failures are retried before
	// the pipe is given up.
	DefaultGrace = 60 * time.Second
	// MaxHold caps the hold time a client may ask for.
	MaxHold = 60 * time.Second
	// minHold is the floor for an adapted hold time.
	minHold = time.Second

	// DefaultUnauthMaxBody and DefaultAuthMaxBody bound a request body when the
	// listener serves without a token and with one.
	DefaultUnauthMaxBody = 1 << 20
	DefaultAuthMaxBody   = 4 << 20

	// maxResponse ends a streamed poll response after this many data bytes, so
	// a path that buffers despite everything holds at most this much.
	maxResponse = 4 << 20
	// chunk is the largest DATA payload in one frame.
	chunk = 256 << 10
	// bodySlack is room left in a request body for the frames' own overhead.
	bodySlack = 16 << 10

	// sessionIDLifetime is how long a session ID from a SYN can start a
	// session: long enough for a first request that has to wait for a slot.
	sessionIDLifetime = 30 * time.Second
	// expirySlack is added to twice the hold time to get a session's idle
	// lifetime.
	expirySlack = 30 * time.Second
	// receiveKeepalive, past a hold, is how long a client receiving data goes
	// without starting a request before it sends an ACK anyway. A response a
	// path has taken whole can take longer than a session's idle lifetime to
	// reach a slow client, and the broker counts only requests.
	receiveKeepalive = expirySlack / 3

	// bufferedRetry is how long a client that found its path buffering stays in
	// buffered mode before trying to stream again.
	bufferedRetry = 10 * time.Minute
	// DefaultMaxStall bounds how long a streamed poll may deliver nothing
	// (DialConfig.MaxStall): StallBound of yamux's default 10 s ping wait.
	DefaultMaxStall = 4 * time.Second
	// stallRetry is how soon a client tries streaming again after a stall;
	// it doubles with stalls in a row, up to bufferedRetry.
	stallRetry = 30 * time.Second
	// synRetryBudget bounds how long Dial retries a SYN the broker refuses as
	// busy.
	synRetryBudget = 10 * time.Second
	// minBeat is the floor on the HEARTBEAT interval a client may ask for:
	// fast enough for the stall bound of a 1 s keepalive.
	minBeat = 100 * time.Millisecond
	// maxSynBody bounds a SYN request's body; a SYN frame is under 100 bytes.
	maxSynBody = 4 << 10
	// keyFrameLen is the length of the KEY frame leading a request's body.
	keyFrameLen = frame.Overhead + sessionKeyLen
	// bufferDetectMin is the shortest response that can show buffering: one
	// that arrives all at once after less than this is just fast.
	bufferDetectMin = time.Second
)

// POLL flags.
const pollBuffered uint8 = 1 // end the response as soon as there is anything to send

// sessionIDLen is the session ID's length in bytes: 128 random bits, then
// the ID's expiry -- the latest its first request may arrive -- as 8 bytes of
// Unix seconds.
const sessionIDLen = 24

// sessionKeyLen is the session key's length in bytes: 256 random bits. The
// SYN's answer carries it, and every later request of the session sends it in
// KeyHeader. It is separate from the ID, which is in the path for routing.
const sessionKeyLen = 32

// KeyHeader carries a session's key, hex-encoded, on each request after the
// SYN.
const KeyHeader = "X-HTC-CCB-Key"

// synParams is a SYN frame's payload. The client sends its window; the server
// answers with its own, the largest request body it accepts, and the new
// session's ID and key.
type synParams struct {
	version uint16
	window  uint64
	maxBody uint32
	session [sessionIDLen]byte
	key     [sessionKeyLen]byte
}

const synLen = 2 + 8 + 4 + sessionIDLen + sessionKeyLen

func (p synParams) encode() []byte {
	b := make([]byte, synLen)
	binary.BigEndian.PutUint16(b[0:2], p.version)
	binary.BigEndian.PutUint64(b[2:10], p.window)
	binary.BigEndian.PutUint32(b[10:14], p.maxBody)
	copy(b[14:14+sessionIDLen], p.session[:])
	copy(b[14+sessionIDLen:], p.key[:])
	return b
}

func decodeSyn(b []byte) (synParams, error) {
	if len(b) < synLen {
		return synParams{}, fmt.Errorf("httpcarrier: bad SYN payload length %d", len(b))
	}
	var p synParams
	p.version = binary.BigEndian.Uint16(b[0:2])
	p.window = binary.BigEndian.Uint64(b[2:10])
	p.maxBody = binary.BigEndian.Uint32(b[10:14])
	copy(p.session[:], b[14:14+sessionIDLen])
	copy(p.key[:], b[14+sessionIDLen:synLen])
	return p, nil
}

func (p synParams) sessionID() string { return hex.EncodeToString(p.session[:]) }

func (p synParams) sessionKey() string { return hex.EncodeToString(p.key[:]) }

// ackParams is an ACK frame's payload, describing the sender's receive side:
// recvd is the cumulative bytes it has received, and limit the offset it will
// accept data up to (bytes consumed plus its window).
type ackParams struct {
	recvd uint64
	limit uint64
	// maxBody, from the broker, is the largest request body it now accepts,
	// which grows once the session's peer is authorized. It is a trailing
	// field: 0 is not sent, and a peer that does not know it ignores it.
	maxBody uint32
}

const (
	ackLen     = 16
	ackBodyLen = ackLen + 4
)

func (a ackParams) frame() *frame.Frame {
	n := ackLen
	if a.maxBody > 0 {
		n = ackBodyLen
	}
	b := make([]byte, n)
	binary.BigEndian.PutUint64(b[0:8], a.recvd)
	binary.BigEndian.PutUint64(b[8:16], a.limit)
	if a.maxBody > 0 {
		binary.BigEndian.PutUint32(b[16:20], a.maxBody)
	}
	return &frame.Frame{Type: frame.ACK, Payload: b}
}

// StallBound is the MaxStall for a carrier whose keepalive pings wait
// pingWait for an answer: two fifths of it. A downstream byte the path holds
// back reaches the client at most MaxStall plus a round trip after it was
// written -- the stall, then a buffered poll -- and an answer to a ping first
// crosses half a round trip the other way, so this leaves the rest, a round
// trip of up to two fifths of the ping wait, for the path.
func StallBound(pingWait time.Duration) time.Duration { return pingWait * 2 / 5 }

func decodeAck(b []byte) (ackParams, error) {
	if len(b) < ackLen {
		return ackParams{}, fmt.Errorf("httpcarrier: bad ACK payload length %d", len(b))
	}
	a := ackParams{recvd: binary.BigEndian.Uint64(b[0:8]), limit: binary.BigEndian.Uint64(b[8:16])}
	if len(b) >= ackBodyLen {
		a.maxBody = binary.BigEndian.Uint32(b[16:20])
	}
	return a, nil
}

// pollParams is a POLL frame's payload: how long the server may hold the poll,
// the client's receive side, as in an ACK, and how often a streamed response
// should carry a HEARTBEAT (0 for none). The buffered-mode flag is in the
// frame's Flags.
type pollParams struct {
	hold time.Duration
	ack  ackParams
	beat time.Duration
}

// pollLen is the payload's length; the beat, last, may be absent.
const (
	pollLen    = 4 + ackLen + 4
	pollMinLen = 4 + ackLen
)

func (p pollParams) frame(buffered bool) *frame.Frame {
	b := make([]byte, pollLen)
	binary.BigEndian.PutUint32(b[0:4], uint32(p.hold/time.Millisecond))
	binary.BigEndian.PutUint64(b[4:12], p.ack.recvd)
	binary.BigEndian.PutUint64(b[12:20], p.ack.limit)
	binary.BigEndian.PutUint32(b[20:24], uint32(p.beat/time.Millisecond))
	f := &frame.Frame{Type: frame.POLL, Payload: b}
	if buffered {
		f.Flags |= pollBuffered
	}
	return f
}

func decodePoll(b []byte) (pollParams, error) {
	if len(b) < pollMinLen {
		return pollParams{}, fmt.Errorf("httpcarrier: bad POLL payload length %d", len(b))
	}
	p := pollParams{
		hold: time.Duration(binary.BigEndian.Uint32(b[0:4])) * time.Millisecond,
		ack:  ackParams{recvd: binary.BigEndian.Uint64(b[4:12]), limit: binary.BigEndian.Uint64(b[12:20])},
	}
	if len(b) >= pollLen {
		p.beat = time.Duration(binary.BigEndian.Uint32(b[20:24])) * time.Millisecond
	}
	return p, nil
}

func heartbeatFrame() *frame.Frame {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(time.Now().UnixNano()))
	return &frame.Frame{Type: frame.Heartbeat, Payload: b}
}

func errorFrame(msg string) *frame.Frame {
	return &frame.Frame{Type: frame.Error, Payload: []byte(msg)}
}

// decodeAll decodes a complete body into frames. The payloads alias body.
func decodeAll(body []byte) ([]frame.Frame, error) {
	var out []frame.Frame
	for len(body) > 0 {
		f, n, err := frame.Decode(body)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
		body = body[n:]
	}
	return out, nil
}
