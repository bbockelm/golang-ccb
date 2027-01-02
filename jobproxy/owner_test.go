package jobproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"net"

	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The test user's own loopback connection is found, and owned by it.
func TestSocketOwner(t *testing.T) {
	if socketOwner == nil {
		t.Skipf("no owner lookup on %s", runtime.GOOS)
	}
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	s, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	client := unmapAP(c.LocalAddr().(*net.TCPAddr).AddrPort())
	server := unmapAP(ln.Addr().(*net.TCPAddr).AddrPort())
	uid, err := SocketOwner(client, server)
	switch {
	case os.Getuid() == 0:
		if err == nil {
			t.Errorf("SocketOwner(%v, %v) = %d, want a refusal of root", client, server, uid)
		}
	case err != nil || uid != os.Getuid():
		t.Fatalf("SocketOwner(%v, %v) = %d, %v, want %d", client, server, uid, err, os.Getuid())
	}
	// No socket has these addresses.
	other := netip.AddrPortFrom(client.Addr(), client.Port()^1)
	if _, err := SocketOwner(other, netip.AddrPortFrom(server.Addr(), 1)); err == nil {
		t.Error("a socket that does not exist had an owner")
	}
}

// pcbFixture builds a pcblist_n buffer: the header, then for each socket an
// xinpcb_n and an xsocket_n (and an xsockbuf_n, which is skipped), then the
// trailer.
type pcbSocket struct {
	pcb           uint64
	local, remote netip.AddrPort
	uid           uint32
	proto         int32
	socketPCB     uint64 // the pcb its xsocket_n names; 0 is pcb
	v6            bool
}

func pcbFixture(socks ...pcbSocket) []byte {
	le := binary.LittleEndian
	gen := make([]byte, xinpgenLen)
	le.PutUint32(gen, xinpgenLen)
	b := append([]byte(nil), gen...)
	for _, s := range socks {
		in := make([]byte, 104)
		le.PutUint32(in[0:], 104)
		le.PutUint32(in[4:], xsoInpcb)
		le.PutUint64(in[8:], s.pcb)
		binary.BigEndian.PutUint16(in[16:], s.remote.Port())
		binary.BigEndian.PutUint16(in[18:], s.local.Port())
		if s.v6 {
			in[44] = inpIPv6
			r, l := s.remote.Addr().As16(), s.local.Addr().As16()
			copy(in[48:], r[:])
			copy(in[64:], l[:])
		} else {
			in[44] = inpIPv4
			r, l := s.remote.Addr().As4(), s.local.Addr().As4()
			copy(in[60:], r[:])
			copy(in[76:], l[:])
		}
		so := make([]byte, 104)
		le.PutUint32(so[0:], 104)
		le.PutUint32(so[4:], xsoSocket)
		pcb := s.socketPCB
		if pcb == 0 {
			pcb = s.pcb
		}
		le.PutUint64(so[28:], pcb)
		le.PutUint32(so[36:], uint32(s.proto)) //nolint:gosec // a protocol number
		le.PutUint32(so[40:], 2)
		le.PutUint32(so[64:], s.uid)
		sb := make([]byte, 32)
		le.PutUint32(sb[0:], 32)
		le.PutUint32(sb[4:], 0x002)
		b = append(append(append(b, in...), so...), sb...)
	}
	return append(b, gen...)
}

func TestPCBOwner(t *testing.T) {
	client := netip.MustParseAddrPort("127.0.0.1:50000")
	server := netip.MustParseAddrPort("127.0.0.1:3128")
	mine := pcbSocket{pcb: 0xa1, local: client, remote: server, uid: 501, proto: ipprotoTCP}
	// The proxy's own end: the same addresses the other way round.
	theirs := pcbSocket{pcb: 0xa2, local: server, remote: client, uid: 0, proto: ipprotoTCP}
	if uid, err := pcbOwner(pcbFixture(theirs, mine), client, server); err != nil || uid != 501 {
		t.Errorf("the client's socket: %d, %v", uid, err)
	}
	v6 := mine
	v6.v6, v6.local, v6.remote = true, netip.MustParseAddrPort("[::ffff:127.0.0.1]:50000"), netip.MustParseAddrPort("[::ffff:127.0.0.1]:3128")
	if uid, err := pcbOwner(pcbFixture(v6), client, server); err != nil || uid != 501 {
		t.Errorf("a v4-mapped socket: %d, %v", uid, err)
	}
	twice := mine
	twice.pcb = 0xa3
	noSocket := mine
	noSocket.socketPCB = 0xdead
	udp := mine
	udp.proto = 17
	whole := pcbFixture(mine)
	for name, buf := range map[string][]byte{
		"no match":               pcbFixture(theirs),
		"two matches":            pcbFixture(mine, twice),
		"no xsocket_n for it":    pcbFixture(noSocket),
		"not TCP":                pcbFixture(udp),
		"empty":                  nil,
		"a bad header":           append([]byte{1, 0, 0, 0}, whole[4:]...),
		"truncated":              whole[:len(whole)-30],
		"a record past the end":  withRecordLen(whole, xinpgenLen, 1<<20),
		"a record of 4 bytes":    withRecordLen(whole, xinpgenLen, 4),
		"a short xinpcb_n":       withRecordLen(whole, xinpgenLen, 40),
		"a short xsocket_n":      withRecordLen(whole, xinpgenLen+104, 40),
		"no trailer":             whole[:len(whole)-xinpgenLen],
		"an xsocket_n in a pair": pcbFixture(mine, pcbSocket{pcb: 0xb1, socketPCB: 0xa1, local: client, remote: server, uid: 0, proto: ipprotoTCP}),
		"root's":                 pcbFixture(pcbSocket{pcb: 0xa1, local: client, remote: server, uid: 0, proto: ipprotoTCP}),
	} {
		if uid, err := pcbOwner(buf, client, server); err == nil {
			t.Errorf("%s: owner %d, want a refusal", name, uid)
		}
	}
}

// withRecordLen is b with the length of the record at off set to n.
func withRecordLen(b []byte, off int, n uint32) []byte {
	b = append([]byte(nil), b...)
	binary.LittleEndian.PutUint32(b[off:], n)
	return b
}

func TestInetDiag(t *testing.T) {
	client := netip.MustParseAddrPort("127.0.0.1:50000")
	server := netip.MustParseAddrPort("127.0.0.1:3128")
	req := inetDiagRequest(client, server, afINET)
	if len(req) != inetDiagReqLen || req[0] != afINET || req[1] != ipprotoTCP ||
		binary.BigEndian.Uint16(req[8:]) != 50000 || binary.BigEndian.Uint16(req[10:]) != 3128 ||
		netip.AddrFrom4([4]byte(req[12:16])) != client.Addr() || netip.AddrFrom4([4]byte(req[28:32])) != server.Addr() {
		t.Errorf("request %x", req)
	}
	msg := make([]byte, inetDiagMsgLen)
	msg[0], msg[1] = afINET, tcpEstablished
	copy(msg[4:], req[8:56]) // the kernel answers with the socket's id
	binary.NativeEndian.PutUint32(msg[64:], 501)
	if uid, err := inetDiagOwner(msg, client, server); err != nil || uid != 501 {
		t.Errorf("owner %d, %v", uid, err)
	}
	if _, err := inetDiagOwner(msg[:60], client, server); err == nil {
		t.Error("a short message had an owner")
	}
	if _, err := inetDiagOwner(msg, server, client); err == nil {
		t.Error("another socket's message was taken")
	}
	bad := append([]byte(nil), msg...)
	bad[0] = 99
	if _, err := inetDiagOwner(bad, client, server); err == nil {
		t.Error("an unknown family was taken")
	}
	for _, state := range []byte{2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12} { // SYN_SENT to NEW_SYN_RECV
		bad := append([]byte(nil), msg...)
		bad[1] = state
		if uid, err := inetDiagOwner(bad, client, server); err == nil {
			t.Errorf("a socket in TCP state %d: owner %d", state, uid)
		}
	}
	root := append([]byte(nil), msg...)
	binary.NativeEndian.PutUint32(root[64:], 0)
	if _, err := inetDiagOwner(root, client, server); err == nil {
		t.Error("a socket of root's was taken")
	}
}

// ownerIs says uid() owns every connection.
func ownerIs(uid func() int) OwnerFunc {
	return func(netip.AddrPort, netip.AddrPort) (int, error) { return uid(), nil }
}

// A secret is used only from a connection owned by the account that
// registered it.
func TestOwnerCheck(t *testing.T) {
	reg := &Registry{}
	secret := newSecret(t)
	if _, _, err := reg.Register(secret, "slot1", 1001, ""); err != nil {
		t.Fatal(err)
	}
	var connects atomic.Int32
	h := &countingHandler{testHandler: &testHandler{reg: reg, names: map[string]string{"echo.test:7": echoServer(t)}}, n: &connects}
	var owner atomic.Int32
	owner.Store(1001)
	_, addr := proxyWith(t, SupervisorConfig{Handler: h, Spawn: UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour}),
		Owner: ownerIs(func() int { return int(owner.Load()) })})

	c, err := dialSOCKS(t, addr, secret, "echo.test:7")
	if err != nil {
		t.Fatalf("from the registering account: %v", err)
	}
	echoes(t, c, "mine")
	_ = c.Close()

	owner.Store(1002)
	if c, err := dialSOCKS(t, addr, secret, "echo.test:7"); err == nil {
		_ = c.Close()
		t.Error("SOCKS5 from another account was let through")
	}
	if _, status := dialCONNECT(t, addr, secret, "echo.test:7", ""); !strings.Contains(status, " 407 ") {
		t.Errorf("CONNECT from another account: %q, want 407", status)
	}
	if n := connects.Load(); n != 1 {
		t.Errorf("%d destinations reached, want 1: one for another account's request", n)
	}
}

// The owner is checked again, on the socket itself, when it is handed over.
func TestOwnerCheckedAtHandoff(t *testing.T) {
	reg := &Registry{}
	secret := newSecret(t)
	if _, _, err := reg.Register(secret, "slot1", 1001, ""); err != nil {
		t.Fatal(err)
	}
	h := &testHandler{reg: reg, names: map[string]string{"echo.test:7": echoServer(t)}}
	var lookups atomic.Int32
	sup, addr := proxyWith(t, SupervisorConfig{Handler: h, Spawn: UnconfinedSpawner(ChildConfig{IdleTimeout: time.Hour}),
		Owner: ownerIs(func() int {
			if lookups.Add(1) == 1 {
				return 1001 // the connect
			}
			return 1002 // the handoff
		})})
	c, status := dialCONNECT(t, addr, secret, "echo.test:7", "")
	if status != "HTTP/1.1 200 Connection established" {
		t.Fatalf("CONNECT: %q", status)
	}
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the connection handed over from another account: %v, want it closed", err)
	}
	if lookups.Load() != 2 {
		t.Errorf("%d owner lookups, want 2", lookups.Load())
	}
	// The child is kept.
	if n := sup.Spawned(); n != 1 {
		t.Errorf("%d children", n)
	}
}

// countingHandler counts the destinations it reaches.
type countingHandler struct {
	*testHandler
	n *atomic.Int32
}

func (h *countingHandler) Connect(ctx context.Context, r Request) (Pending, Code) {
	p, code := h.testHandler.Connect(ctx, r)
	if code == CodeOK {
		h.n.Add(1)
	}
	return p, code
}

// pcbOwner reads what the kernel gives it: nothing in it may make it panic,
// and it finds an owner only for a socket with the addresses asked for.
func FuzzPCBOwner(f *testing.F) {
	client := netip.MustParseAddrPort("127.0.0.1:50000")
	server := netip.MustParseAddrPort("127.0.0.1:3128")
	f.Add(pcbFixture(pcbSocket{pcb: 1, local: client, remote: server, uid: 7, proto: ipprotoTCP}))
	f.Add(pcbFixture())
	f.Fuzz(func(t *testing.T, b []byte) {
		if uid, err := pcbOwner(b, client, server); err == nil && (uid == 0 || !pcbHasTuple(b, client, server)) {
			t.Fatalf("pcbOwner found owner %d without a socket from %v to %v in %x", uid, client, server, b)
		}
		if len(b) >= inetDiagMsgLen {
			if uid, err := inetDiagOwner(b, client, server); err == nil && (uid == 0 || b[1] != tcpEstablished ||
				!diagHasTuple(b, client, server)) {
				t.Fatalf("inetDiagOwner found owner %d without an established socket from %v to %v in %x", uid, client, server, b)
			}
		}
	})
}

// pcbHasTuple reports whether, at any offset, b holds an xinpcb_n for a
// socket from client to server: a superset of the records pcbOwner walks.
func pcbHasTuple(b []byte, client, server netip.AddrPort) bool {
	for o := 0; o+xinpcbNLen <= len(b); o++ {
		r := b[o:]
		if binary.LittleEndian.Uint32(r[4:]) != xsoInpcb ||
			binary.BigEndian.Uint16(r[18:]) != client.Port() || binary.BigEndian.Uint16(r[16:]) != server.Port() {
			continue
		}
		v4 := netip.AddrFrom4([4]byte(r[76:80])) == client.Addr() && netip.AddrFrom4([4]byte(r[60:64])) == server.Addr()
		v6 := netip.AddrFrom16([16]byte(r[64:80])).Unmap() == client.Addr() && netip.AddrFrom16([16]byte(r[48:64])).Unmap() == server.Addr()
		if v4 || v6 {
			return true
		}
	}
	return false
}

// diagHasTuple reports whether the inet_diag_msg b names the socket from
// client to server.
func diagHasTuple(b []byte, client, server netip.AddrPort) bool {
	id := b[4:52]
	if binary.BigEndian.Uint16(id[0:]) != client.Port() || binary.BigEndian.Uint16(id[2:]) != server.Port() {
		return false
	}
	switch b[0] {
	case afINET:
		return netip.AddrFrom4([4]byte(id[4:8])) == client.Addr() && netip.AddrFrom4([4]byte(id[20:24])) == server.Addr()
	case afINET6:
		return netip.AddrFrom16([16]byte(id[4:20])).Unmap() == client.Addr() && netip.AddrFrom16([16]byte(id[20:36])).Unmap() == server.Addr()
	}
	return false
}
