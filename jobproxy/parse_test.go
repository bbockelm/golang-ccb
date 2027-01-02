package jobproxy

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

// fakeAsker answers as a broker that knows one secret and allows one
// destination.
type fakeAsker struct {
	secret   string
	allow    string // host
	checks   int
	connects []Request
}

func (a *fakeAsker) check(secret []byte) Code {
	a.checks++
	if string(secret) != a.secret {
		return CodeBadCredential
	}
	return CodeOK
}

func (a *fakeAsker) connect(r Request) Code {
	a.connects = append(a.connects, r)
	switch {
	case string(r.Secret) != a.secret:
		return CodeBadCredential
	case r.Host != a.allow:
		return CodeNotAllowed
	}
	return CodeOK
}

func socksHello(user, pass string) []byte {
	b := []byte{5, 2, 0, 2, 1, byte(len(user))}
	b = append(b, user...)
	b = append(b, byte(len(pass)))
	return append(b, pass...)
}

func socksConnect(atyp byte, addr []byte, port uint16) []byte {
	b := []byte{5, 1, 0, atyp}
	if atyp == socksAtypDomain {
		b = append(b, byte(len(addr)))
	}
	b = append(b, addr...)
	return binary.BigEndian.AppendUint16(b, port)
}

func TestSOCKS5(t *testing.T) {
	name := []byte("api.example.org")
	for _, tc := range []struct {
		name     string
		in       []byte
		ok       bool
		reply    []byte // the server's bytes
		connects int
	}{
		{"a domain", append(socksHello("job", "s3"), socksConnect(socksAtypDomain, name, 443)...), true,
			[]byte{5, 2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 1},
		{"a bad secret", append(socksHello("job", "no"), socksConnect(socksAtypDomain, name, 443)...), false,
			[]byte{5, 2, 1, 1}, 0},
		{"no username/password method", []byte{5, 1, 0}, false, []byte{5, 0xff}, 0},
		{"BIND", append(socksHello("job", "s3"), 5, 2, 0, 1, 1, 2, 3, 4, 0, 80), false,
			[]byte{5, 2, 1, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0}, 0},
		{"UDP ASSOCIATE", append(socksHello("job", "s3"), 5, 3, 0, 1, 1, 2, 3, 4, 0, 80), false,
			[]byte{5, 2, 1, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0}, 0},
		{"an unknown address type", append(socksHello("job", "s3"), 5, 1, 0, 9), false,
			[]byte{5, 2, 1, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0}, 0},
		{"a name with a slash", append(socksHello("job", "s3"), socksConnect(socksAtypDomain, []byte("a/b"), 443)...), false,
			[]byte{5, 2, 1, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0}, 0},
		{"a destination not allowed", append(socksHello("job", "s3"), socksConnect(socksAtypIPv4, []byte{192, 0, 2, 1}, 443)...), false,
			[]byte{5, 2, 1, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0}, 1},
	} {
		a := &fakeAsker{secret: "s3", allow: "api.example.org"}
		var out bytes.Buffer
		ok, err := serveSOCKS5(bufio.NewReader(bytes.NewReader(tc.in)), &out, a)
		if ok != tc.ok || (ok && err != nil) {
			t.Errorf("%s: ok %v, %v", tc.name, ok, err)
		}
		if !bytes.Equal(out.Bytes(), tc.reply) {
			t.Errorf("%s: replied % x, want % x", tc.name, out.Bytes(), tc.reply)
		}
		if len(a.connects) != tc.connects {
			t.Errorf("%s: %d connects, want %d", tc.name, len(a.connects), tc.connects)
		}
	}
}

func TestSOCKS5Addresses(t *testing.T) {
	for want, in := range map[string][]byte{
		"192.0.2.7":   socksConnect(socksAtypIPv4, []byte{192, 0, 2, 7}, 8080),
		"2001:db8::7": socksConnect(socksAtypIPv6, []byte{0x20, 1, 0xd, 0xb8, 14: 0, 15: 7}, 8080),
		"192.0.2.8":   socksConnect(socksAtypIPv6, []byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2, 15: 8}, 8080),
	} {
		a := &fakeAsker{secret: "s", allow: want}
		ok, err := serveSOCKS5(bufio.NewReader(bytes.NewReader(append(socksHello("", "s"), in...))), &bytes.Buffer{}, a)
		if !ok || err != nil || a.connects[0].Host != want || a.connects[0].Port != 8080 || a.connects[0].Proto != ProtoSOCKS5 {
			t.Errorf("%s: ok %v, %v, asked %+v", want, ok, err, a.connects)
		}
	}
}

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestHTTPConnect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		in     string
		ok     bool
		status string
	}{
		{"CONNECT", "CONNECT api.example.org:443 HTTP/1.1\r\nHost: api.example.org:443\r\nProxy-Authorization: " + basic("job", "s3") + "\r\n\r\n", true, "200"},
		{"CONNECT to an IPv6 address", "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nproxy-authorization: " + basic("job", "s3") + "\r\n\r\n", false, "403"},
		{"no credential", "CONNECT api.example.org:443 HTTP/1.1\r\n\r\n", false, "407"},
		{"a bad secret", "CONNECT api.example.org:443 HTTP/1.1\r\nProxy-Authorization: " + basic("job", "x") + "\r\n\r\n", false, "407"},
		{"another scheme", "CONNECT api.example.org:443 HTTP/1.1\r\nProxy-Authorization: Bearer s3\r\n\r\n", false, "407"},
		{"plain http", "GET http://api.example.org/ HTTP/1.1\r\nProxy-Authorization: " + basic("job", "s3") + "\r\n\r\n", false, "405"},
		{"no port", "CONNECT api.example.org HTTP/1.1\r\nProxy-Authorization: " + basic("job", "s3") + "\r\n\r\n", false, "400"},
		{"port 0", "CONNECT api.example.org:0 HTTP/1.1\r\nProxy-Authorization: " + basic("job", "s3") + "\r\n\r\n", false, "400"},
		{"HTTP/2", "CONNECT api.example.org:443 HTTP/2\r\n\r\n", false, "400"},
		{"a header without a colon", "CONNECT api.example.org:443 HTTP/1.1\r\nnonsense\r\n\r\n", false, "400"},
		{"too many headers", "CONNECT api.example.org:443 HTTP/1.1\r\n" + strings.Repeat("X: y\r\n", 65) + "\r\n", false, "400"},
		{"too long a head", "CONNECT api.example.org:443 HTTP/1.1\r\nX: " + strings.Repeat("y", 9000) + "\r\n\r\n", false, "400"},
	} {
		a := &fakeAsker{secret: "s3", allow: "api.example.org"}
		var out bytes.Buffer
		ok, err := serveHTTP(bufio.NewReaderSize(strings.NewReader(tc.in), maxHTTPHead), &out, a)
		if ok != tc.ok || (ok && err != nil) {
			t.Errorf("%s: ok %v, %v", tc.name, ok, err)
		}
		if got := out.String(); !strings.HasPrefix(got, "HTTP/1.1 "+tc.status+" ") {
			t.Errorf("%s: replied %q, want %s", tc.name, got, tc.status)
		}
		if tc.status == "407" && !strings.Contains(out.String(), "Proxy-Authenticate: Basic") {
			t.Errorf("%s: no challenge in %q", tc.name, out.String())
		}
		if tc.status == "405" && !strings.Contains(out.String(), "https://") {
			t.Errorf("%s: the refusal does not say what to do: %q", tc.name, out.String())
		}
	}
}

// What the child reads of a client past its request goes to the broker with
// the client; what it reads is bounded.
func TestEarlyData(t *testing.T) {
	in := "CONNECT api.example.org:443 HTTP/1.1\r\nProxy-Authorization: " + basic("job", "s3") + "\r\n\r\nclient hello"
	br := bufio.NewReaderSize(strings.NewReader(in), maxHTTPHead)
	if ok, err := serveHTTP(br, &bytes.Buffer{}, &fakeAsker{secret: "s3", allow: "api.example.org"}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if early, _ := br.Peek(br.Buffered()); string(early) != "client hello" {
		t.Errorf("early bytes %q", early)
	}
	in = "CONNECT api.example.org:443 HTTP/1.1\r\nProxy-Authorization: " + basic("job", "s3") + "\r\n\r\n" + strings.Repeat("x", MaxEarly+1)
	a := &fakeAsker{secret: "s3", allow: "api.example.org"}
	if ok, _ := serveHTTP(bufio.NewReaderSize(strings.NewReader(in), maxHTTPHead), &bytes.Buffer{}, a); ok || len(a.connects) != 0 {
		t.Errorf("more than %d early bytes: ok %v after %d connects", MaxEarly, ok, len(a.connects))
	}
}

// fuzzAsker answers from the fuzzer's choice, and checks what it is asked.
type fuzzAsker struct {
	t    *testing.T
	code Code
}

func (a fuzzAsker) check(secret []byte) Code {
	if len(secret) == 0 || len(secret) > MaxSecret {
		a.t.Fatalf("asked to check a secret of %d bytes", len(secret))
	}
	return a.code
}

func (a fuzzAsker) connect(r Request) Code {
	if _, err := AppendFrame(nil, Frame{Type: FrameConnect, Proto: r.Proto, Secret: r.Secret, Host: r.Host, Port: r.Port, Client: cl}); err != nil {
		a.t.Fatalf("asked to connect with a request the broker would refuse: %+v: %v", r, err)
	}
	return a.code
}

// countingReader records how far a parser reads.
type countingReader struct {
	r *bytes.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func FuzzSOCKS5(f *testing.F) {
	f.Add(append(socksHello("job", "s3"), socksConnect(socksAtypDomain, []byte("example.org"), 443)...), byte(0))
	f.Add(append(socksHello("job", "s3"), socksConnect(socksAtypIPv6, make([]byte, 16), 1)...), byte(2))
	f.Add([]byte{5, 1, 2, 1, 0, 0}, byte(1))
	f.Fuzz(func(t *testing.T, in []byte, code byte) {
		cr := &countingReader{r: bytes.NewReader(in)}
		br := bufio.NewReaderSize(cr, maxHTTPHead)
		ok, err := serveSOCKS5(br, &bytes.Buffer{}, fuzzAsker{t, Code(code % 6)})
		if ok && Code(code%6) != CodeOK {
			t.Fatalf("connected on %v", Code(code%6))
		}
		if ok && err == nil && br.Buffered() > MaxEarly {
			t.Fatalf("%d early bytes", br.Buffered())
		}
	})
}

func FuzzHTTPConnect(f *testing.F) {
	f.Add([]byte("CONNECT example.org:443 HTTP/1.1\r\nProxy-Authorization: "+basic("job", "s3")+"\r\n\r\n"), byte(0))
	f.Add([]byte("GET http://example.org/ HTTP/1.0\r\n\r\n"), byte(0))
	f.Add([]byte("CONNECT [::1]:1 HTTP/1.1\r\nProxy-Authorization: Basic Og==\r\n\r\n"), byte(3))
	f.Fuzz(func(t *testing.T, in []byte, code byte) {
		br := bufio.NewReaderSize(bytes.NewReader(in), maxHTTPHead)
		ok, err := serveHTTP(br, &bytes.Buffer{}, fuzzAsker{t, Code(code % 6)})
		if ok && Code(code%6) != CodeOK {
			t.Fatalf("connected on %v", Code(code%6))
		}
		if ok && err == nil && br.Buffered() > MaxEarly {
			t.Fatalf("%d early bytes", br.Buffered())
		}
	})
}
