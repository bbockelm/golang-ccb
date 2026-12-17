//go:build unix

package vpn

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// The gateway is the job's DNS server. It asks the configured resolvers over
// TCP from the exit, so a lookup leaves from where the connection that follows
// it does, and never from this host. All sessions share one cache.

const (
	dnsPort = 53

	// dnsMinUDP is the largest answer a client that says nothing takes over
	// UDP, and dnsMaxUDP the largest sent to one that asks for more. A longer
	// answer is sent empty and marked truncated, and the client asks again
	// over TCP.
	dnsMinUDP = 512
	dnsMaxUDP = 4096
	dnsMaxTCP = 1<<16 - 1

	// dnsTimeout bounds a lookup, and dnsServerTimeout what one resolver may
	// take of it. A stub resolver waits five seconds.
	dnsTimeout       = 10 * time.Second
	dnsServerTimeout = 4 * time.Second

	// dnsIdle is how long a connection to a resolver, or from a job, is kept
	// with nothing asked over it.
	dnsIdle = 20 * time.Second
	// strayDNSIdle is the same for a job's UDP flow to another server.
	strayDNSIdle = 10 * time.Second

	// The cache holds at most dnsCacheEntries answers of dnsCacheAnswer
	// bytes each: 16 MiB.
	dnsCacheEntries = 4096
	dnsCacheAnswer  = 4 << 10 // a longer answer is not kept
	dnsMaxTTL       = time.Hour
	dnsMaxNegative  = 5 * time.Minute

	// maxDNSInFlight bounds the lookups being made for all sessions.
	maxDNSInFlight = 1024
)

// isDNS reports whether the gateway answers for dst: itself, and any private
// address, since the resolvers a job was given by mistake -- Docker passes the
// host's own when it is not told otherwise -- are not reachable from the exit.
func (sess *session) isDNS(dst netip.AddrPort) bool {
	return dst.Port() == dnsPort && (dst.Addr() == sess.plan.DNS || dst.Addr().IsPrivate())
}

// serveDNS answers queries on c until the session ends or, if idle is not 0,
// c has been idle that long.
func (sess *session) serveDNS(c *gonet.UDPConn, idle time.Duration) {
	defer context.AfterFunc(sess.ctx, func() { _ = c.Close() })()
	buf := make([]byte, dnsMaxUDP)
	for {
		if idle > 0 {
			_ = c.SetReadDeadline(time.Now().Add(idle))
		}
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if sess.ctx.Err() != nil || idle > 0 {
				return
			}
			continue // an ICMP error from the job, not the socket's end
		}
		select {
		case sess.lookups <- struct{}{}:
		default:
			continue
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-sess.lookups }()
			if resp := sess.srv.dns.answer(sess.ctx, query, true, &sess.dnsShare); resp != nil {
				_, _ = c.WriteTo(resp, from)
			}
		}()
	}
}

// serveDNSStream answers queries on a job's TCP connection, in turn. They
// count against the session's lookups as those over UDP do.
func (sess *session) serveDNSStream(c net.Conn) {
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(sess.ctx, func() { _ = c.Close() })()
	for {
		_ = c.SetDeadline(time.Now().Add(dnsIdle))
		query, err := readDNS(c)
		if err != nil {
			return
		}
		select {
		case sess.lookups <- struct{}{}:
		case <-sess.ctx.Done():
			return
		}
		resp := sess.srv.dns.answer(sess.ctx, query, false, &sess.dnsShare)
		<-sess.lookups
		if resp == nil || writeDNS(c, resp) != nil {
			return
		}
	}
}

// DNS over a stream is a message's length, two bytes, and the message.

func readDNS(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeDNS(w io.Writer, msg []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
	return err
}

// resolver looks names up for every session.
type resolver struct {
	servers []*dnsServer

	mu       sync.Mutex
	cache    map[dnsKey]*list.Element // of *dnsResult
	lru      *list.List               // most recently used first
	inFlight map[dnsKey]*dnsCall
	sessions int
}

// dnsShare is the lookups a session has started that have not ended, which
// may be after the session has. The resolver's mu guards it.
type dnsShare struct{ n int }

// session counts a session that may look names up, or with -1 one that ended.
func (r *resolver) session(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions += n
}

// mayStartLocked reports whether the session of share may start a lookup.
// Past half of maxDNSInFlight a session gets no more than an equal part, so
// that names that are slow to answer, asked for by a few, leave room for the
// others.
func (r *resolver) mayStartLocked(share *dnsShare) bool {
	if len(r.inFlight) >= maxDNSInFlight {
		return false
	}
	return share == nil || len(r.inFlight) < maxDNSInFlight/2 || share.n < maxDNSInFlight/max(r.sessions, 1)
}

type dnsKey struct {
	name  string // lower case
	typ   dnsmessage.Type
	class dnsmessage.Class
}

// dnsResult is what a resolver said. An answer is passed on whole; of a
// negative one, its SOA says how long it holds. It is kept as the resolver
// sent it, which is several times smaller than the records it holds.
type dnsResult struct {
	key      dnsKey
	rcode    dnsmessage.RCode
	msg      []byte // the resolver's message; nil if it did not parse
	negative bool   // its authority's SOA is passed on
	at       time.Time
	ttl      time.Duration // 0 is not kept
}

// records are the answers to pass on, and the authority.
func (res *dnsResult) records() (answers, authority []dnsmessage.Resource) {
	var m dnsmessage.Message
	if res.msg == nil || m.Unpack(res.msg) != nil {
		return nil, nil
	}
	if res.negative {
		authority = soaOf(m.Authorities)
	}
	return m.Answers, authority
}

// soaOf is the last SOA record of rs, if there is one.
func soaOf(rs []dnsmessage.Resource) []dnsmessage.Resource {
	for i := len(rs) - 1; i >= 0; i-- {
		if _, ok := rs[i].Body.(*dnsmessage.SOAResource); ok {
			return rs[i : i+1]
		}
	}
	return nil
}

type dnsCall struct {
	done chan struct{}
	res  *dnsResult // nil if the lookup failed
}

func newResolver(dial func(context.Context, netip.AddrPort) (net.Conn, error), servers []netip.AddrPort) *resolver {
	r := &resolver{cache: map[dnsKey]*list.Element{}, lru: list.New(), inFlight: map[dnsKey]*dnsCall{}}
	for _, addr := range servers {
		r.servers = append(r.servers, &dnsServer{addr: addr, dial: dial, dialing: make(chan struct{}, 1)})
	}
	return r
}

// answer answers one query, or returns nil if it is not one. A lookup it starts
// counts against share, if not nil.
func (r *resolver) answer(ctx context.Context, query []byte, udp bool, share *dnsShare) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil || hdr.Response {
		return nil
	}
	resp := dnsmessage.Message{Header: dnsmessage.Header{ID: hdr.ID, Response: true, OpCode: hdr.OpCode,
		RecursionDesired: hdr.RecursionDesired, RecursionAvailable: true}}
	qs, err := p.AllQuestions()
	room := dnsMaxTCP
	if udp {
		room = udpRoom(&p)
	}
	switch {
	case err != nil || len(qs) != 1:
		resp.RCode = dnsmessage.RCodeFormatError
		return packDNS(resp, room)
	case hdr.OpCode != 0 || qs[0].Class != dnsmessage.ClassINET:
		resp.RCode = dnsmessage.RCodeNotImplemented
		return packDNS(resp, room)
	}
	q := qs[0]
	resp.Questions = qs

	// The network is IPv4 only, so no name has an IPv6 address on it. Whether
	// the name exists is still worth getting right: NXDOMAIN here would have a
	// client discard the IPv4 address it asked for at the same time. So an
	// AAAA query is an A query with the addresses left out, which is also one
	// lookup for the pair rather than two.
	typ := q.Type
	if typ == dnsmessage.TypeAAAA {
		typ = dnsmessage.TypeA
	}
	res := r.lookup(ctx, dnsKey{strings.ToLower(q.Name.String()), typ, q.Class}, q.Name, share)
	if res == nil {
		resp.RCode = dnsmessage.RCodeServerFailure
		return packDNS(resp, room)
	}
	resp.RCode = res.rcode
	age := uint32(time.Since(res.at) / time.Second)
	if typ == q.Type {
		answers, authority := res.records()
		resp.Answers = aged(answers, age)
		resp.Authorities = aged(authority, age)
	}
	return packDNS(resp, room)
}

// udpRoom is how long an answer the sender of a query can take, as its EDNS
// record says. p is past the questions.
func udpRoom(p *dnsmessage.Parser) int {
	room := dnsMinUDP
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return room
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return room
		}
		if h.Type == dnsmessage.TypeOPT {
			return min(max(int(h.Class), dnsMinUDP), dnsMaxUDP)
		}
		if p.SkipAdditional() != nil {
			return room
		}
	}
}

// aged is rs with their TTLs reduced by age seconds.
func aged(rs []dnsmessage.Resource, age uint32) []dnsmessage.Resource {
	out := make([]dnsmessage.Resource, len(rs))
	for i, rr := range rs {
		rr.Header.TTL -= min(age, rr.Header.TTL)
		out[i] = rr
	}
	return out
}

// packDNS encodes m, empty and marked truncated if it needs more than room.
func packDNS(m dnsmessage.Message, room int) []byte {
	msg, err := m.Pack()
	if err != nil {
		m.Answers, m.Authorities, m.RCode = nil, nil, dnsmessage.RCodeServerFailure
		msg, err = m.Pack()
	} else if len(msg) > room {
		m.Answers, m.Authorities, m.Truncated = nil, nil, true
		msg, err = m.Pack()
	}
	if err != nil {
		return nil
	}
	return msg
}

// lookup returns what the resolvers say about k, or nil if none of them
// answers. Sessions that ask the same thing at once share one lookup, which
// outlives the session that started it and counts against its share.
func (r *resolver) lookup(ctx context.Context, k dnsKey, name dnsmessage.Name, share *dnsShare) *dnsResult {
	r.mu.Lock()
	if e := r.cache[k]; e != nil {
		res := e.Value.(*dnsResult)
		if time.Since(res.at) < res.ttl {
			r.lru.MoveToFront(e)
			r.mu.Unlock()
			return res
		}
		r.lru.Remove(e)
		delete(r.cache, k)
	}
	call := r.inFlight[k]
	if call == nil {
		if !r.mayStartLocked(share) {
			r.mu.Unlock()
			return nil
		}
		call = &dnsCall{done: make(chan struct{})}
		r.inFlight[k] = call
		if share != nil {
			share.n++
		}
		go func() {
			lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dnsTimeout)
			defer cancel()
			res := r.ask(lctx, k, name)
			r.mu.Lock()
			call.res = res
			delete(r.inFlight, k)
			if share != nil {
				share.n--
			}
			r.keepLocked(res)
			r.mu.Unlock()
			close(call.done)
		}()
	}
	r.mu.Unlock()
	select {
	case <-call.done:
		return call.res
	case <-ctx.Done():
		return nil
	}
}

func (r *resolver) keepLocked(res *dnsResult) {
	if res == nil || res.ttl <= 0 {
		return
	}
	if e := r.cache[res.key]; e != nil {
		r.lru.Remove(e)
	}
	r.cache[res.key] = r.lru.PushFront(res)
	for r.lru.Len() > dnsCacheEntries {
		e := r.lru.Back()
		r.lru.Remove(e)
		delete(r.cache, e.Value.(*dnsResult).key)
	}
}

// ask asks each resolver in turn until one answers.
func (r *resolver) ask(ctx context.Context, k dnsKey, name dnsmessage.Name) *dnsResult {
	var refused *dnsResult
	for _, s := range r.servers {
		sctx, cancel := context.WithTimeout(ctx, dnsServerTimeout)
		msg, err := s.exchange(sctx, dnsmessage.Question{Name: name, Type: k.typ, Class: k.class})
		cancel()
		if err != nil {
			continue
		}
		res := readResult(k, msg)
		if res.rcode == dnsmessage.RCodeSuccess || res.rcode == dnsmessage.RCodeNameError {
			return res
		}
		refused = res // the next may do better
	}
	return refused
}

// readResult reads a resolver's answer, and how long it may be kept.
func readResult(k dnsKey, msg []byte) *dnsResult {
	res := &dnsResult{key: k, rcode: dnsmessage.RCodeServerFailure, at: time.Now()}
	var m dnsmessage.Message
	if err := m.Unpack(msg); err != nil {
		return res
	}
	res.rcode, res.msg = m.RCode, msg
	if m.RCode != dnsmessage.RCodeSuccess && m.RCode != dnsmessage.RCodeNameError {
		return res
	}
	ttl := dnsMaxTTL
	for _, rr := range m.Answers {
		ttl = min(ttl, time.Duration(rr.Header.TTL)*time.Second)
	}
	if !answers(k.typ, m.Answers) {
		// No such name, or none of this type: kept as long as the zone's SOA
		// says, and not at all without one.
		res.negative = true
		soa := time.Duration(0)
		if rr := soaOf(m.Authorities); rr != nil {
			soa = time.Duration(min(rr[0].Header.TTL, rr[0].Body.(*dnsmessage.SOAResource).MinTTL)) * time.Second
		}
		ttl = min(ttl, soa, dnsMaxNegative)
	}
	if len(msg) <= dnsCacheAnswer {
		res.ttl = ttl
	}
	return res
}

// answers reports whether rs has a record of type t, not only the aliases on
// the way to none.
func answers(t dnsmessage.Type, rs []dnsmessage.Resource) bool {
	for _, rr := range rs {
		if rr.Header.Type == t || t == dnsmessage.TypeALL {
			return true
		}
	}
	return false
}

// dnsServer is one resolver, and the connection to it that lookups share.
type dnsServer struct {
	addr netip.AddrPort
	dial func(context.Context, netip.AddrPort) (net.Conn, error)

	dialing chan struct{} // held by the lookup opening the connection
	mu      sync.Mutex
	conn    *dnsConn
}

// exchange asks q. A resolver closes a connection it finds idle, which shows
// only when it is used, so a lookup that fails on one already open is tried
// once more on a new one.
func (s *dnsServer) exchange(ctx context.Context, q dnsmessage.Question) ([]byte, error) {
	for {
		c, reused, err := s.connection(ctx)
		if err != nil {
			return nil, err
		}
		msg, err := c.exchange(ctx, q)
		if err == nil || !reused || ctx.Err() != nil {
			return msg, err
		}
	}
}

func (s *dnsServer) connection(ctx context.Context) (c *dnsConn, reused bool, err error) {
	if c := s.live(); c != nil {
		return c, true, nil
	}
	select {
	case s.dialing <- struct{}{}:
		defer func() { <-s.dialing }()
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
	if c := s.live(); c != nil {
		return c, true, nil
	}
	raw, err := s.dial(ctx, s.addr)
	if err != nil {
		return nil, false, err
	}
	c = &dnsConn{Conn: raw, waiting: map[uint16]dnsWaiter{}}
	go c.readAnswers()
	s.mu.Lock()
	s.conn = c
	s.mu.Unlock()
	return c, false, nil
}

func (s *dnsServer) live() *dnsConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil && !s.conn.closed() {
		return s.conn
	}
	return nil
}

// dnsConn is a connection to a resolver with any number of questions on it.
type dnsConn struct {
	net.Conn
	writing sync.Mutex

	mu      sync.Mutex
	next    uint16
	waiting map[uint16]dnsWaiter // nil once the connection has failed
}

type dnsWaiter struct {
	q  dnsmessage.Question
	ch chan []byte // closed without an answer if the connection fails
}

var errDNSClosed = errors.New("the connection to the resolver closed")

func (c *dnsConn) closed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waiting == nil
}

func (c *dnsConn) exchange(ctx context.Context, q dnsmessage.Question) ([]byte, error) {
	w := dnsWaiter{q: q, ch: make(chan []byte, 1)}
	c.mu.Lock()
	if c.waiting == nil {
		c.mu.Unlock()
		return nil, errDNSClosed
	}
	// maxDNSInFlight leaves IDs free.
	for _, taken := c.waiting[c.next]; taken; _, taken = c.waiting[c.next] {
		c.next++
	}
	id := c.next
	c.next++
	c.waiting[id] = w
	_ = c.SetReadDeadline(time.Now().Add(dnsIdle))
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiting, id)
		c.mu.Unlock()
	}()

	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{q}}
	msg, err := m.Pack()
	if err != nil {
		return nil, err
	}
	c.writing.Lock()
	_ = c.SetWriteDeadline(time.Now().Add(dnsServerTimeout))
	err = writeDNS(c, msg)
	c.writing.Unlock()
	if err != nil {
		_ = c.Close() // part of the message may have gone
		return nil, fmt.Errorf("asking the resolver: %w", err)
	}
	select {
	case msg, ok := <-w.ch:
		if !ok {
			return nil, errDNSClosed
		}
		return msg, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// readAnswers hands each answer to whoever asked, until the connection fails
// or is idle.
func (c *dnsConn) readAnswers() {
	defer func() {
		_ = c.Close()
		c.mu.Lock()
		waiting := c.waiting
		c.waiting = nil
		c.mu.Unlock()
		for _, w := range waiting {
			close(w.ch)
		}
	}()
	for {
		msg, err := readDNS(c)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(msg)
		if err != nil || !hdr.Response {
			return
		}
		q, err := p.Question()
		c.mu.Lock()
		w, ok := c.waiting[hdr.ID]
		// A resolver may leave the question out of an error.
		if ok && (err != nil && hdr.RCode == dnsmessage.RCodeSuccess || err == nil && !sameQuestion(q, w.q)) {
			ok = false
		}
		if ok {
			delete(c.waiting, hdr.ID)
		}
		c.mu.Unlock()
		if ok {
			w.ch <- msg
		}
	}
}

func sameQuestion(a, b dnsmessage.Question) bool {
	return a.Type == b.Type && a.Class == b.Class && strings.EqualFold(a.Name.String(), b.Name.String())
}
