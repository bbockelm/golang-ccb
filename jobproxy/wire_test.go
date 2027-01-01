package jobproxy

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	frames := []Frame{
		{Type: FrameCheck, ID: 1, Secret: []byte("s")},
		{Type: FrameConnect, ID: 2, Proto: ProtoSOCKS5, Secret: bytes.Repeat([]byte("k"), MaxSecret), Host: "api.example.org", Port: 443},
		{Type: FrameConnect, ID: 3, Proto: ProtoHTTP, Secret: []byte("x"), Host: "2001:db8::1", Port: 1},
		{Type: FrameHandoff, ID: 4, Early: []byte("hello")},
		{Type: FrameHandoff, ID: 5, Early: bytes.Repeat([]byte{0}, MaxEarly)},
		{Type: FrameAbandon, ID: 6},
		{Type: FrameResult, ID: 7, Code: CodeUnreachable},
	}
	var stream []byte
	for _, f := range frames {
		var err error
		if stream, err = AppendFrame(stream, f); err != nil {
			t.Fatalf("encoding %+v: %v", f, err)
		}
	}
	for i, want := range frames {
		// Every prefix short of the whole frame asks for more.
		for cut := 0; cut < frameLen(stream); cut++ {
			if _, n, err := DecodeFrame(stream[:cut]); n != 0 || err != nil {
				t.Fatalf("frame %d cut at %d: n=%d err=%v", i, cut, n, err)
			}
		}
		got, n, err := DecodeFrame(stream)
		if err != nil || n == 0 {
			t.Fatalf("frame %d: n=%d err=%v", i, n, err)
		}
		if len(want.Early) == 0 {
			got.Early = nil
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("frame %d: got %+v, want %+v", i, got, want)
		}
		stream = stream[n:]
	}
}

func frameLen(b []byte) int { return 2 + int(b[0])<<8 + int(b[1]) }

func TestFrameRefusals(t *testing.T) {
	for name, f := range map[string]Frame{
		"an empty secret":     {Type: FrameCheck, ID: 1},
		"a long secret":       {Type: FrameCheck, ID: 1, Secret: bytes.Repeat([]byte("k"), MaxSecret+1)},
		"port 0":              {Type: FrameConnect, ID: 1, Proto: ProtoHTTP, Secret: []byte("k"), Host: "h"},
		"an empty host":       {Type: FrameConnect, ID: 1, Proto: ProtoHTTP, Secret: []byte("k"), Port: 1},
		"a host with a slash": {Type: FrameConnect, ID: 1, Proto: ProtoHTTP, Secret: []byte("k"), Host: "a/b", Port: 1},
		"a host with a zone":  {Type: FrameConnect, ID: 1, Proto: ProtoHTTP, Secret: []byte("k"), Host: "fe80::1%eth0", Port: 1},
		"an unknown protocol": {Type: FrameConnect, ID: 1, Proto: 9, Secret: []byte("k"), Host: "h", Port: 1},
		"too much early data": {Type: FrameHandoff, ID: 1, Early: make([]byte, MaxEarly+1)},
		"an unknown code":     {Type: FrameResult, ID: 1, Code: 99},
		"an unknown type":     {Type: 0x7f, ID: 1},
	} {
		if _, err := AppendFrame(nil, f); !errors.Is(err, errFrame) {
			t.Errorf("%s: encoded (%v)", name, err)
		}
	}
	for name, b := range map[string][]byte{
		"length 0":            {0, 0},
		"length past the max": {0x20, 0x01},
		"no id":               {0, 3, FrameAbandon, 0, 0},
		"a trailing byte":     {0, 6, FrameAbandon, 0, 0, 0, 1, 9},
		"a short string":      {0, 7, FrameCheck, 0, 0, 0, 1, 5, 'a'},
		"result without code": {0, 5, FrameResult, 0, 0, 0, 1},
	} {
		if _, _, err := DecodeFrame(b); !errors.Is(err, errFrame) {
			t.Errorf("%s: decoded (%v)", name, err)
		}
	}
}

func TestValidHost(t *testing.T) {
	for h, want := range map[string]bool{
		"example.org": true, "example.org.": true, "a_b-c.d": true, "192.0.2.1": true, "2001:db8::1": true,
		"": false, ".": false, ".a": false, "a..b": false, "a b": false, "a/b": false, "a%b": false,
		"fe80::1%lo0": false, strings.Repeat("a", 64) + ".org": false, strings.Repeat("a.", 128): false,
	} {
		if got := ValidHost(h); got != want {
			t.Errorf("ValidHost(%q) = %v, want %v", h, got, want)
		}
	}
}

// The broker decodes whatever the child sends. A frame it accepts must
// encode to the same bytes, so nothing it acts on was read differently from
// how it was sent.
func FuzzDecodeFrame(f *testing.F) {
	for _, fr := range []Frame{
		{Type: FrameCheck, ID: 1, Secret: []byte("secret")},
		{Type: FrameConnect, ID: 2, Proto: ProtoSOCKS5, Secret: []byte("k"), Host: "example.org", Port: 443},
		{Type: FrameHandoff, ID: 3, Early: []byte("GET /")},
		{Type: FrameAbandon, ID: 4},
		{Type: FrameResult, ID: 5, Code: CodeOK},
	} {
		b, _ := AppendFrame(nil, fr)
		f.Add(b)
	}
	f.Add([]byte{0xff, 0xff, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, n, err := DecodeFrame(b)
		if err != nil || n == 0 {
			return
		}
		if n > len(b) || n > MaxFrame+2 {
			t.Fatalf("took %d of %d bytes", n, len(b))
		}
		again, err := AppendFrame(nil, fr)
		if err != nil {
			t.Fatalf("a decoded frame does not encode: %+v: %v", fr, err)
		}
		if !bytes.Equal(again, b[:n]) {
			t.Fatalf("re-encoded as %x, read from %x", again, b[:n])
		}
	})
}
