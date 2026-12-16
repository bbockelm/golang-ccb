//go:build unix

package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

var (
	testResolver  = netip.MustParseAddrPort("8.8.8.8:53")
	testResolver2 = netip.MustParseAddrPort("1.1.1.1:53")
	webAddr       = [4]byte{93, 184, 216, 34}
)

// zone is a resolver that answers from a table.
type zone struct {
	asked  atomic.Int64
	answer func(q dnsmessage.Question) dnsmessage.Message // nil: standard
	drop   func(asked int64) bool                         // close instead of answering
	ignore func(q dnsmessage.Question) bool               // never answer
}

func (z *zone) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	for {
		msg, err := readDNS(c)
		if err != nil {
			return
		}
		n := z.asked.Add(1)
		if z.drop != nil && z.drop(n) {
			return
		}
		var m dnsmessage.Message
		if err := m.Unpack(msg); err != nil || len(m.Questions) != 1 {
			return
		}
		if z.ignore != nil && z.ignore(m.Questions[0]) {
			continue
		}
		f := z.answer
		if f == nil {
			f = standard
		}
		resp := f(m.Questions[0])
		resp.ID, resp.Response, resp.Questions = m.ID, true, m.Questions
		out, err := resp.Pack()
		if err != nil || writeDNS(c, out) != nil {
			return
		}
	}
}

func rr(q dnsmessage.Question, ttl uint32, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: ttl}, Body: body}
}

func soa(q dnsmessage.Question, ttl, minTTL uint32) dnsmessage.Resource {
	z := dnsmessage.MustNewName("example.org.")
	r := rr(q, ttl, &dnsmessage.SOAResource{NS: z, MBox: z, MinTTL: minTTL})
	r.Header.Name = z
	return r
}

// standard answers for a zone in which www has an IPv4 address, big has 100
// TXT records, broken fails, and nothing else exists.
func standard(q dnsmessage.Question) (m dnsmessage.Message) {
	switch strings.ToLower(q.Name.String()) {
	case "www.example.org.":
		if q.Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{rr(q, 60, &dnsmessage.AResource{A: webAddr})}
			return m
		}
	case "big.example.org.":
		for i := range 100 {
			m.Answers = append(m.Answers, rr(q, 60, &dnsmessage.TXTResource{TXT: []string{fmt.Sprintf("record number %d", i)}}))
		}
		return m
	case "broken.example.org.":
		m.RCode = dnsmessage.RCodeServerFailure
		return m
	default:
		m.RCode = dnsmessage.RCodeNameError
	}
	m.Authorities = []dnsmessage.Resource{soa(q, 600, 30)}
	return m
}

func question(name string, typ dnsmessage.Type) dnsmessage.Question {
	return dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}
}

// ask sends r a query for name, as a job's UDP query or a TCP one.
func ask(t *testing.T, r *resolver, name string, typ dnsmessage.Type, udp bool) dnsmessage.Message {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 77, RecursionDesired: true},
		Questions: []dnsmessage.Question{question(name, typ)}}
	msg, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(r.answer(t.Context(), msg, udp, nil)); err != nil {
		t.Fatal(err)
	}
	if m.ID != 77 || !m.Response || len(m.Questions) != 1 || m.Questions[0] != q.Questions[0] {
		t.Errorf("the answer to %s %s is not to that question: %+v", name, typ, m)
	}
	return m
}

// pipeNet dials zones over pipes, which a synctest bubble can wait on.
func pipeNet(zones map[netip.AddrPort]*zone) func(context.Context, netip.AddrPort) (net.Conn, error) {
	return func(_ context.Context, a netip.AddrPort) (net.Conn, error) {
		z := zones[a]
		if z == nil {
			return nil, errors.New("unreachable")
		}
		near, far := net.Pipe()
		go z.serve(far)
		return near, nil
	}
}

// Whether a name exists does not depend on the type asked for, and an IPv6
// address is never among the answers, as there is no way to reach one.
func TestDNSAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		z := &zone{}
		r := newResolver(pipeNet(map[netip.AddrPort]*zone{testResolver: z}), []netip.AddrPort{testResolver})
		for _, tc := range []struct {
			name    string
			typ     dnsmessage.Type
			rcode   dnsmessage.RCode
			answers int
		}{
			{"www.example.org.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1},
			{"www.example.org.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, 0},
			{"www.example.org.", dnsmessage.TypeMX, dnsmessage.RCodeSuccess, 0},
			{"gone.example.org.", dnsmessage.TypeA, dnsmessage.RCodeNameError, 0},
			{"gone.example.org.", dnsmessage.TypeAAAA, dnsmessage.RCodeNameError, 0},
			{"broken.example.org.", dnsmessage.TypeA, dnsmessage.RCodeServerFailure, 0},
			{"broken.example.org.", dnsmessage.TypeAAAA, dnsmessage.RCodeServerFailure, 0},
		} {
			m := ask(t, r, tc.name, tc.typ, true)
			if m.RCode != tc.rcode || len(m.Answers) != tc.answers || m.Truncated {
				t.Errorf("%s %s: %s with %d answers, want %s with %d", tc.name, tc.typ, m.RCode, len(m.Answers), tc.rcode, tc.answers)
			}
		}
		time.Sleep(dnsIdle + time.Second) // the connection to the resolver ends
	})
}

func TestDNSCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		z := &zone{}
		r := newResolver(pipeNet(map[netip.AddrPort]*zone{testResolver: z}), []netip.AddrPort{testResolver})
		step := func(name string, typ dnsmessage.Type, after time.Duration, wantAsked int64) dnsmessage.Message {
			t.Helper()
			time.Sleep(after)
			m := ask(t, r, name, typ, true)
			if got := z.asked.Load(); got != wantAsked {
				t.Errorf("%s %s: the resolver has been asked %d times, want %d", name, typ, got, wantAsked)
			}
			return m
		}
		step("www.example.org.", dnsmessage.TypeA, 0, 1)
		if m := step("WWW.example.org.", dnsmessage.TypeA, 20*time.Second, 1); m.Answers[0].Header.TTL != 40 {
			t.Errorf("TTL after 20 s of 60 is %d", m.Answers[0].Header.TTL)
		}
		step("www.example.org.", dnsmessage.TypeAAAA, 0, 1)
		step("www.example.org.", dnsmessage.TypeA, 41*time.Second, 2)
		// A name that does not exist is kept as long as its zone says: 30 s.
		step("gone.example.org.", dnsmessage.TypeA, 0, 3)
		step("gone.example.org.", dnsmessage.TypeA, 29*time.Second, 3)
		step("gone.example.org.", dnsmessage.TypeA, 2*time.Second, 4)
		// A failure is not kept.
		step("broken.example.org.", dnsmessage.TypeA, 0, 5)
		step("broken.example.org.", dnsmessage.TypeA, 0, 6)
		time.Sleep(dnsIdle + time.Second)
	})
}

func TestDNSCacheBounded(t *testing.T) {
	r := newResolver(nil, nil)
	for i := range dnsCacheEntries + 10 {
		r.keepLocked(&dnsResult{key: dnsKey{name: fmt.Sprint(i)}, ttl: time.Minute, at: time.Now()})
	}
	if len(r.cache) != dnsCacheEntries || r.lru.Len() != dnsCacheEntries {
		t.Errorf("%d entries (%d listed), want %d", len(r.cache), r.lru.Len(), dnsCacheEntries)
	}
	if r.cache[dnsKey{name: "0"}] != nil || r.cache[dnsKey{name: "10"}] == nil {
		t.Error("the oldest entries are not the ones that went")
	}
}

// Sessions asking for a name at once share a lookup, and one that goes away
// does not take it from the others.
func TestDNSLookupsShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		z := &zone{answer: func(q dnsmessage.Question) dnsmessage.Message {
			time.Sleep(time.Second)
			return standard(q)
		}}
		r := newResolver(pipeNet(map[netip.AddrPort]*zone{testResolver: z}), []netip.AddrPort{testResolver})
		q := question("www.example.org.", dnsmessage.TypeA)
		k := dnsKey{"www.example.org.", q.Type, q.Class}
		first, cancel := context.WithCancel(t.Context())
		got := make(chan *dnsResult, 3)
		go func() { got <- r.lookup(first, k, q.Name, nil) }()
		synctest.Wait()
		for range 2 {
			go func() { got <- r.lookup(t.Context(), k, q.Name, nil) }()
		}
		synctest.Wait()
		cancel()
		if res := <-got; res != nil {
			t.Errorf("the cancelled lookup returned %+v", res)
		}
		for range 2 {
			res := <-got
			if res == nil {
				t.Error("a shared lookup returned nothing")
				continue
			}
			if answers, _ := res.records(); len(answers) != 1 {
				t.Errorf("a shared lookup returned %d answers", len(answers))
			}
		}
		if n := z.asked.Load(); n != 1 {
			t.Errorf("the resolver was asked %d times", n)
		}
		time.Sleep(dnsIdle + time.Second)
	})
}

func TestDNSFailover(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first         *zone
		first2, rcode int64 // times the first is asked, and the answer
	}{
		{name: "unreachable"},
		{name: "silent", first: &zone{answer: func(dnsmessage.Question) dnsmessage.Message {
			time.Sleep(time.Minute)
			return dnsmessage.Message{}
		}}},
		{name: "refuses", first: &zone{answer: func(dnsmessage.Question) dnsmessage.Message {
			return dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeRefused}}
		}}},
		{name: "closes", first: &zone{drop: func(int64) bool { return true }}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				zones := map[netip.AddrPort]*zone{testResolver2: {}}
				if tc.first != nil {
					zones[testResolver] = tc.first
				}
				r := newResolver(pipeNet(zones), []netip.AddrPort{testResolver, testResolver2})
				start := time.Now()
				if m := ask(t, r, "www.example.org.", dnsmessage.TypeA, true); len(m.Answers) != 1 {
					t.Errorf("no answer from the second resolver: %+v", m)
				}
				if d := time.Since(start); d > 5*time.Second {
					t.Errorf("took %s, longer than a stub resolver waits", d)
				}
				time.Sleep(2 * time.Minute)
			})
		})
	}
}

// A resolver closes a connection it finds idle. The lookup that discovers it
// is made again on another.
func TestDNSReconnects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		z := &zone{drop: func(n int64) bool { return n == 2 }}
		r := newResolver(pipeNet(map[netip.AddrPort]*zone{testResolver: z}), []netip.AddrPort{testResolver})
		ask(t, r, "www.example.org.", dnsmessage.TypeA, true)
		if m := ask(t, r, "gone.example.org.", dnsmessage.TypeA, true); m.RCode != dnsmessage.RCodeNameError {
			t.Errorf("after the resolver closed the connection: %s", m.RCode)
		}
		time.Sleep(dnsIdle + time.Second)
	})
}

// An answer to another question is not an answer.
func TestDNSWrongQuestion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dial := func(context.Context, netip.AddrPort) (net.Conn, error) {
			near, far := net.Pipe()
			go func() {
				defer func() { _ = far.Close() }()
				msg, err := readDNS(far)
				var m dnsmessage.Message
				if err != nil || m.Unpack(msg) != nil {
					return
				}
				m.Response = true
				m.Questions[0].Name = dnsmessage.MustNewName("evil.example.org.")
				m.Answers = []dnsmessage.Resource{rr(m.Questions[0], 60, &dnsmessage.AResource{A: [4]byte{6, 6, 6, 6}})}
				out, _ := m.Pack()
				_ = writeDNS(far, out)
				_, _ = readDNS(far)
			}()
			return near, nil
		}
		r := newResolver(dial, []netip.AddrPort{testResolver})
		if m := ask(t, r, "www.example.org.", dnsmessage.TypeA, true); m.RCode != dnsmessage.RCodeServerFailure {
			t.Errorf("took the answer to another question: %+v", m)
		}
		time.Sleep(dnsIdle + time.Second)
	})
}

// A client that says it can take more than 512 bytes over UDP gets more; one
// that cannot take the answer is told to ask over TCP.
func TestDNSSizes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		z := &zone{}
		r := newResolver(pipeNet(map[netip.AddrPort]*zone{testResolver: z}), []netip.AddrPort{testResolver})
		if m := ask(t, r, "big.example.org.", dnsmessage.TypeTXT, true); !m.Truncated || len(m.Answers) != 0 {
			t.Errorf("over UDP: truncated %v with %d answers", m.Truncated, len(m.Answers))
		}
		if m := ask(t, r, "big.example.org.", dnsmessage.TypeTXT, false); m.Truncated || len(m.Answers) != 100 {
			t.Errorf("over TCP: truncated %v with %d answers", m.Truncated, len(m.Answers))
		}
		q := dnsmessage.Message{Questions: []dnsmessage.Question{question("big.example.org.", dnsmessage.TypeTXT)}}
		var opt dnsmessage.ResourceHeader
		if err := opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, false); err != nil {
			t.Fatal(err)
		}
		q.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
		msg, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(r.answer(t.Context(), msg, true, nil)); err != nil || len(m.Answers) != 100 {
			t.Errorf("over UDP with room for 4096: %d answers, %v", len(m.Answers), err)
		}
		time.Sleep(dnsIdle + time.Second)
	})
}

func TestDNSBadQueries(t *testing.T) {
	r := newResolver(nil, nil)
	pack := func(m dnsmessage.Message) []byte {
		msg, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}
	q := question("www.example.org.", dnsmessage.TypeA)
	chaos := q
	chaos.Class = dnsmessage.ClassCHAOS
	for _, tc := range []struct {
		name  string
		msg   []byte
		rcode dnsmessage.RCode
		none  bool
	}{
		{name: "empty", none: true},
		{name: "short", msg: []byte{1, 2, 3}, none: true},
		{name: "a response", msg: pack(dnsmessage.Message{Header: dnsmessage.Header{Response: true}}), none: true},
		{name: "no question", msg: pack(dnsmessage.Message{}), rcode: dnsmessage.RCodeFormatError},
		{name: "two questions", msg: pack(dnsmessage.Message{Questions: []dnsmessage.Question{q, q}}), rcode: dnsmessage.RCodeFormatError},
		{name: "an update", msg: pack(dnsmessage.Message{Header: dnsmessage.Header{OpCode: 5}, Questions: []dnsmessage.Question{q}}), rcode: dnsmessage.RCodeNotImplemented},
		{name: "another class", msg: pack(dnsmessage.Message{Questions: []dnsmessage.Question{chaos}}), rcode: dnsmessage.RCodeNotImplemented},
	} {
		out := r.answer(t.Context(), tc.msg, true, nil)
		if tc.none {
			if out != nil {
				t.Errorf("%s: answered", tc.name)
			}
			continue
		}
		var m dnsmessage.Message
		if err := m.Unpack(out); err != nil || m.RCode != tc.rcode {
			t.Errorf("%s: %s, %v; want %s", tc.name, m.RCode, err, tc.rcode)
		}
	}
}

// jobLookup asks over c, a job's connection to a DNS server.
func jobLookup(t *testing.T, c net.Conn, stream bool, q dnsmessage.Question) dnsmessage.Message {
	t.Helper()
	msg, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 9}, Questions: []dnsmessage.Question{q}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	var resp []byte
	if stream {
		if err = writeDNS(c, msg); err == nil {
			resp, err = readDNS(c)
		}
	} else if _, err = c.Write(msg); err == nil {
		resp = make([]byte, 4096)
		var n int
		n, err = c.Read(resp)
		resp = resp[:n]
	}
	var m dnsmessage.Message
	if err != nil || m.Unpack(resp) != nil {
		t.Fatalf("no answer to %s: %v", q.Name, err)
	}
	return m
}

// Jobs reach the gateway's DNS over UDP and TCP, and by the private address of
// a resolver they were given by mistake; a public one is an ordinary
// destination. Sessions share the cache.
func TestDNSFromJobs(t *testing.T) {
	n := newFakeNet()
	z := &zone{}
	n.serve(testResolver.String(), z.serve)
	path, _ := startServer(t, Config{Network: n})
	q := question("www.example.org.", dnsmessage.TypeA)
	for range 2 {
		j := startJob(t, path, vpnwire.Hello{})
		for _, at := range []string{"10.77.0.1:53", "192.168.65.7:53"} {
			ap := netip.MustParseAddrPort(at)
			for stream, c := range map[bool]net.Conn{false: j.dialUDP(ap), true: j.mustDial(ap)} {
				m := jobLookup(t, c, stream, q)
				if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != webAddr {
					t.Errorf("%s (stream %v): %+v", at, stream, m)
				}
			}
		}
	}
	if got := z.asked.Load(); got != 1 {
		t.Errorf("the resolver was asked %d times, want once for both sessions", got)
	}
	n.mu.Lock()
	flows := len(n.flows)
	n.mu.Unlock()
	if flows != 0 {
		t.Errorf("%d lookups went out as flows of the jobs'", flows)
	}
	jobLookup(t, startJob(t, path, vpnwire.Hello{}).mustDial(testResolver), true, q)
	if got := z.asked.Load(); got != 2 {
		t.Error("a job's connection to a public resolver did not go to it")
	}
}

// What the cache holds is bounded by the bytes of the answers, not by how
// many records they hold.
func TestDNSCacheMemory(t *testing.T) {
	z := &zone{answer: func(q dnsmessage.Question) dnsmessage.Message {
		m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}}
		// Each record is a dozen bytes on the wire, and over 500 unpacked.
		for i := range 230 {
			m.Answers = append(m.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 3600},
				Body:   &dnsmessage.MXResource{Pref: uint16(i), MX: q.Name}})
		}
		return m
	}}
	r := newResolver(pipeNet(map[netip.AddrPort]*zone{testResolver: z}), []netip.AddrPort{testResolver})
	before := heapBytes()
	for i := range dnsCacheEntries {
		m := ask(t, r, fmt.Sprintf("n%d.example.org.", i), dnsmessage.TypeMX, false)
		if len(m.Answers) != 230 {
			t.Fatalf("%d answers", len(m.Answers))
		}
	}
	if n := r.lru.Len(); n != dnsCacheEntries {
		t.Fatalf("%d answers kept", n)
	}
	if grew := heapBytes() - before; grew > 4*dnsCacheEntries*dnsCacheAnswer {
		t.Errorf("the cache holds %d MiB", grew>>20)
	}
	runtime.KeepAlive(r)
}

func heapBytes() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// Names whose resolvers never answer, asked for by one session, leave room for
// another session's lookups.
func TestDNSShareOfLookups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		z := &zone{ignore: func(q dnsmessage.Question) bool { return strings.Contains(q.Name.String(), "tarpit") }}
		r := newResolver(pipeNet(map[netip.AddrPort]*zone{testResolver: z}), []netip.AddrPort{testResolver})
		r.session(2)
		var greedy, other dnsShare
		lookup := func(name string, share *dnsShare) *dnsResult {
			q := question(name, dnsmessage.TypeA)
			return r.lookup(t.Context(), dnsKey{name, q.Type, q.Class}, q.Name, share)
		}
		for i := range maxDNSInFlight {
			go lookup(fmt.Sprintf("n%d.tarpit.example.", i), &greedy)
		}
		synctest.Wait()
		r.mu.Lock()
		started := greedy.n
		r.mu.Unlock()
		if started != maxDNSInFlight/2 {
			t.Errorf("one of two sessions started %d lookups, want %d", started, maxDNSInFlight/2)
		}
		if res := lookup("www.example.org.", &other); res == nil || res.rcode != dnsmessage.RCodeSuccess {
			t.Errorf("the other session's lookup: %+v", res)
		}
		time.Sleep(dnsTimeout + dnsIdle)
		r.mu.Lock()
		defer r.mu.Unlock()
		if greedy.n != 0 || other.n != 0 || len(r.inFlight) != 0 {
			t.Errorf("%d and %d lookups are counted, %d in flight", greedy.n, other.n, len(r.inFlight))
		}
	})
}
