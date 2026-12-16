//go:build vpne2e

package vpne2e

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"

	"golang.org/x/net/dns/dnsmessage"
)

// The servers the jobs reach are this same binary, run in containers with
// E2E_ROLE set.

const roleVariable = "E2E_ROLE"

func runRole(role string) {
	switch role {
	case "web":
		go serveUDP()
		go func() { log.Fatal(http.ListenAndServe(":25", web{})) }()
		log.Fatal(http.ListenAndServe(":80", web{}))
	case "dns":
		log.Fatal(serveDNS())
	}
	log.Fatalf("no role %q", role)
}

// web says who is asking, or sends /bytes/N bytes, or counts what it is sent.
type web struct{}

func (web) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if r.Method == http.MethodPost {
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprintf(w, "received %d\n", n)
		return
	}
	var n int64
	if _, err := fmt.Sscanf(r.URL.Path, "/bytes/%d", &n); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		_, _ = io.CopyN(w, zeros{}, n)
		return
	}
	_, _ = fmt.Fprintf(w, "hello %s from %s\n", host, os.Getenv("HOSTNAME"))
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// serveUDP echoes datagrams on port 7.
func serveUDP() {
	pc, err := net.ListenPacket("udp", ":7")
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 1<<16)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			log.Fatal(err)
		}
		_, _ = pc.WriteTo(buf[:n], from)
	}
}

// serveDNS answers for web.example.test over TCP, and logs who asks what.
func serveDNS() error {
	l, err := net.Listen("tcp", ":53")
	if err != nil {
		return err
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer func() { _ = c.Close() }()
			for {
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				var m dnsmessage.Message
				if err := m.Unpack(msg); err != nil || len(m.Questions) != 1 {
					return
				}
				q := m.Questions[0]
				log.Printf("query %s %s from %s", q.Name, q.Type, c.RemoteAddr())
				m.Response, m.Additionals = true, nil
				switch {
				case q.Name.String() != webName+".":
					m.RCode = dnsmessage.RCodeNameError
				case q.Type == dnsmessage.TypeA:
					m.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 1},
						Body:   &dnsmessage.AResource{A: [4]byte(net.ParseIP(webAddr).To4())},
					}}
				}
				out, err := m.Pack()
				if err != nil {
					return
				}
				if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
					return
				}
			}
		}()
	}
}
