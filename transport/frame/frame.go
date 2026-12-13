// Package frame is the wire frame shared by the carriers that build a reliable
// byte pipe out of something that is not one: the filesystem tunnel
// (transport/fstun) appends frames to segment files, and the HTTPS
// request/response carrier (transport/httpcarrier) sends them in request and
// response bodies. docs/TRANSPORTS.md §4.2 is the normative layout.
//
// A frame is a fixed header, a payload and a trailing CRC32C:
//
//	type(1) flags(1) seq(8) dataOff(8) length(4) payload(length) crc32c(4)
//
// all big-endian. The CRC covers the header and the payload.
package frame

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

// Type is the 1-byte type tag leading every frame.
type Type uint8

const (
	SYN       Type = 1 // open a direction; payload is the carrier's own parameters
	DATA      Type = 2 // stream bytes
	ACK       Type = 3 // acknowledgement; payload is carrier-specific
	Heartbeat Type = 4 // liveness; payload is uint64 wall-clock nanos (debug)
	FIN       Type = 5 // half-close: no more DATA from this writer
	Error     Type = 6 // abort the whole pipe; payload = UTF-8 reason
	ROLL      Type = 7 // fstun: last frame in a segment; payload = uint32 next segment index
	POLL      Type = 8 // httpcarrier: ask for downstream data; payload is the poll parameters
	KEY       Type = 9 // httpcarrier: the session's key, leading a request's body
)

func (t Type) String() string {
	switch t {
	case SYN:
		return "SYN"
	case DATA:
		return "DATA"
	case ACK:
		return "ACK"
	case Heartbeat:
		return "HEARTBEAT"
	case FIN:
		return "FIN"
	case Error:
		return "ERROR"
	case ROLL:
		return "ROLL"
	case POLL:
		return "POLL"
	case KEY:
		return "KEY"
	default:
		return fmt.Sprintf("frame.Type(%d)", uint8(t))
	}
}

const (
	// HeaderLen is the fixed frame header: type(1) flags(1) seq(8) dataOff(8) length(4).
	HeaderLen = 22
	// CRCLen is the trailing CRC32C.
	CRCLen = 4
	// Overhead is the bytes a frame adds to its payload.
	Overhead = HeaderLen + CRCLen
	// MaxPayload bounds a single frame's payload so a torn tail is cheap to
	// re-read and a hostile length cannot force a huge allocation.
	MaxPayload = 1 << 20 // 1 MiB
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// ErrIncomplete means the bytes for a full frame are not yet present: a partial
// append still becoming visible, or plain EOF. The caller should wait and
// re-read from the same offset; it is not corruption.
var ErrIncomplete = errors.New("frame: incomplete frame")

// ErrCorrupt means a frame whose declared bytes are fully present failed its
// CRC, or declared an impossible length. Fatal for the pipe.
var ErrCorrupt = errors.New("frame: corrupt frame")

// Frame is one decoded wire frame.
type Frame struct {
	Type    Type
	Flags   uint8
	Seq     uint64
	DataOff uint64 // cumulative DATA payload bytes BEFORE this frame
	Payload []byte
}

// AppendTo encodes f (header, payload, CRC) onto dst and returns the extended
// slice.
func (f *Frame) AppendTo(dst []byte) []byte {
	var hdr [HeaderLen]byte
	hdr[0] = byte(f.Type)
	hdr[1] = f.Flags
	binary.BigEndian.PutUint64(hdr[2:10], f.Seq)
	binary.BigEndian.PutUint64(hdr[10:18], f.DataOff)
	binary.BigEndian.PutUint32(hdr[18:22], uint32(len(f.Payload)))

	crc := crc32.New(crcTable)
	_, _ = crc.Write(hdr[:])
	_, _ = crc.Write(f.Payload)

	dst = append(dst, hdr[:]...)
	dst = append(dst, f.Payload...)
	var tr [CRCLen]byte
	binary.BigEndian.PutUint32(tr[:], crc.Sum32())
	return append(dst, tr[:]...)
}

// Decode decodes one frame from the front of buf. It returns the frame and the
// number of bytes consumed. If buf does not yet hold a complete frame it returns
// ErrIncomplete (consumed == 0); the caller should wait for more bytes. A
// fully-present frame that fails its CRC or declares an impossible length
// returns ErrCorrupt.
//
// The returned frame's payload aliases buf; callers that retain it past the next
// read must copy.
func Decode(buf []byte) (Frame, int, error) {
	if len(buf) < HeaderLen {
		return Frame{}, 0, ErrIncomplete
	}
	length := binary.BigEndian.Uint32(buf[18:22])
	if length > MaxPayload {
		return Frame{}, 0, fmt.Errorf("%w: payload length %d exceeds max %d", ErrCorrupt, length, MaxPayload)
	}
	total := HeaderLen + int(length) + CRCLen
	if len(buf) < total {
		return Frame{}, 0, ErrIncomplete
	}

	payload := buf[HeaderLen : HeaderLen+int(length)]
	want := binary.BigEndian.Uint32(buf[HeaderLen+int(length) : total])
	crc := crc32.New(crcTable)
	_, _ = crc.Write(buf[:HeaderLen])
	_, _ = crc.Write(payload)
	if crc.Sum32() != want {
		return Frame{}, 0, ErrCorrupt
	}

	f := Frame{
		Type:    Type(buf[0]),
		Flags:   buf[1],
		Seq:     binary.BigEndian.Uint64(buf[2:10]),
		DataOff: binary.BigEndian.Uint64(buf[10:18]),
		Payload: payload,
	}
	return f, total, nil
}

// Reader decodes frames from a byte stream, such as an HTTP body, one at a time
// as they arrive.
type Reader struct {
	r   io.Reader
	hdr [HeaderLen]byte
	buf []byte
}

// NewReader returns a Reader decoding frames from r.
func NewReader(r io.Reader) *Reader { return &Reader{r: r} }

// Next returns the next frame. It returns io.EOF at a clean end of stream (on a
// frame boundary), io.ErrUnexpectedEOF when the stream ends inside a frame, and
// ErrCorrupt for a frame that fails its CRC or declares an impossible length.
// Other errors are the underlying reader's.
//
// The returned frame's payload is valid until the next call.
func (r *Reader) Next() (Frame, error) {
	if _, err := io.ReadFull(r.r, r.hdr[:]); err != nil {
		return Frame{}, err // io.EOF on a boundary, io.ErrUnexpectedEOF inside the header
	}
	length := binary.BigEndian.Uint32(r.hdr[18:22])
	if length > MaxPayload {
		return Frame{}, fmt.Errorf("%w: payload length %d exceeds max %d", ErrCorrupt, length, MaxPayload)
	}
	need := HeaderLen + int(length) + CRCLen
	if cap(r.buf) < need {
		r.buf = make([]byte, need)
	}
	r.buf = r.buf[:need]
	copy(r.buf, r.hdr[:])
	if _, err := io.ReadFull(r.r, r.buf[HeaderLen:]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, err
	}
	f, _, err := Decode(r.buf)
	return f, err
}
