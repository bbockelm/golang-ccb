package frame

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"testing"
	"testing/iotest"
)

func TestRoundTripEveryType(t *testing.T) {
	for _, typ := range []Type{SYN, DATA, ACK, Heartbeat, FIN, Error, ROLL, POLL, KEY} {
		f := Frame{Type: typ, Flags: 0x5a, Seq: 1<<40 + 3, DataOff: 1<<50 + 7, Payload: []byte("payload-" + typ.String())}
		enc := f.AppendTo([]byte("prefix"))
		if !bytes.HasPrefix(enc, []byte("prefix")) {
			t.Fatalf("%s: AppendTo did not append", typ)
		}
		enc = enc[len("prefix"):]
		if len(enc) != len(f.Payload)+Overhead {
			t.Fatalf("%s: encoded %d bytes, want %d", typ, len(enc), len(f.Payload)+Overhead)
		}
		got, n, err := Decode(enc)
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if n != len(enc) || got.Type != typ || got.Flags != f.Flags || got.Seq != f.Seq || got.DataOff != f.DataOff || !bytes.Equal(got.Payload, f.Payload) {
			t.Fatalf("%s: decoded %+v (n=%d), want %+v", typ, got, n, f)
		}
	}
}

func TestDecodeRejectsOversizeLengthWithoutWaiting(t *testing.T) {
	f := Frame{Type: DATA, Payload: []byte("x")}
	enc := f.AppendTo(nil)
	// Declare a length past the cap: this must be corruption at once, not a
	// request to wait for a megabyte that will never arrive.
	enc[18], enc[19], enc[20], enc[21] = 0x7f, 0xff, 0xff, 0xff
	if _, _, err := Decode(enc[:HeaderLen]); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Decode = %v, want ErrCorrupt", err)
	}
	if _, err := NewReader(bytes.NewReader(enc)).Next(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Reader.Next = %v, want ErrCorrupt", err)
	}
}

// The streaming reader must reassemble frames whatever the read boundaries --
// an HTTP body arrives in chunks that have nothing to do with frames -- and
// tell a clean end from a truncated one.
func TestReaderAcrossArbitraryChunking(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var stream []byte
	var want []Frame
	for i := range 200 {
		p := make([]byte, rng.IntN(3000))
		for j := range p {
			p[j] = byte(rng.Uint32())
		}
		f := Frame{Type: Type(1 + i%8), Seq: uint64(i), DataOff: uint64(i * 10), Payload: p}
		want = append(want, f)
		stream = f.AppendTo(stream)
	}
	r := NewReader(iotest.OneByteReader(bytes.NewReader(stream)))
	for i, w := range want {
		got, err := r.Next()
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if got.Type != w.Type || got.Seq != w.Seq || got.DataOff != w.DataOff || !bytes.Equal(got.Payload, w.Payload) {
			t.Fatalf("frame %d differs", i)
		}
	}
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("after the last frame: %v, want io.EOF", err)
	}

	// Cut inside the last frame: a body a proxy truncated is not a clean end.
	last := stream[len(stream)-want[len(want)-1].len():]
	for _, cut := range []int{1, HeaderLen - 1, HeaderLen + 1, len(last) - 1} {
		r := NewReader(bytes.NewReader(last[:cut]))
		if _, err := r.Next(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("cut at %d: %v, want io.ErrUnexpectedEOF", cut, err)
		}
	}
}

func TestReaderDetectsAlteredBody(t *testing.T) {
	f := Frame{Type: DATA, DataOff: 5, Payload: []byte("a body a proxy rewrote")}
	enc := f.AppendTo(nil)
	enc[HeaderLen+3] ^= 0x20
	if _, err := NewReader(bytes.NewReader(enc)).Next(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Next = %v, want ErrCorrupt", err)
	}
}

func (f Frame) len() int { return len(f.Payload) + Overhead }
