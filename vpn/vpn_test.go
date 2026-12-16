//go:build unix

package vpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

func TestTCP(t *testing.T) {
	n := newFakeNet()
	dst := n.serve("93.184.216.34:80", echo)
	path, _ := startServer(t, Config{Network: n})
	j := startJob(t, path, vpnwire.Hello{Label: "job 12.0"})

	if j.plan.Address != vpnwire.DefaultAddress || j.plan.Gateway != vpnwire.DefaultGateway ||
		j.plan.DNS != vpnwire.DefaultGateway {
		t.Errorf("plan = %+v, want the default addresses", j.plan)
	}
	c := j.mustDial(dst)
	sent := make([]byte, 256<<10)
	_, _ = rand.Read(sent)
	go func() {
		_, _ = c.Write(sent)
		_ = c.(interface{ CloseWrite() error }).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, sent) {
		t.Fatalf("echoed %d bytes of %d, err %v", len(got), len(sent), err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	f := n.flows[0]
	if f.Network != "tcp" || f.Dst != dst || f.UID != uint32(os.Getuid()) || f.Label != "job 12.0" {
		t.Errorf("flow = %+v", f)
	}
}

// A destination the exit cannot reach, or refuses, is refused to the job
// rather than left to time out, and so is the job's own subnet.
func TestTCPRefused(t *testing.T) {
	n := newFakeNet()
	path, _ := startServer(t, Config{Network: n})
	j := startJob(t, path, vpnwire.Hello{})
	for _, dst := range []string{"93.184.216.34:81", "10.77.0.9:80", "10.77.0.1:80"} {
		if _, err := j.dial(netip.MustParseAddrPort(dst)); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("dialing %s: %v, want refused", dst, err)
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.flows) != 1 {
		t.Errorf("flows = %v, want only the one outside the subnet", n.flows)
	}
}

// The session is the connection: a client that closes it ends the session even
// while it holds the interface, and a broker that stops ends it too.
func TestSessionEnds(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(j *job, stop func())
	}{
		{"client closes", func(j *job, _ func()) { _ = j.conn.Close() }},
		{"broker stops", func(_ *job, stop func()) { stop() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newFakeNet()
			dst := n.serve("93.184.216.34:80", echo)
			path, stop := startServer(t, Config{Network: n})
			j := startJob(t, path, vpnwire.Hello{})
			c := j.mustDial(dst)
			_, _ = c.Write([]byte("x"))
			if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			if n.sessions.Load() != 1 || n.relaying.Load() != 1 {
				t.Fatalf("%d sessions, %d flows; want 1 of each", n.sessions.Load(), n.relaying.Load())
			}
			tc.end(j, stop)
			eventually(t, "the session and its flow to end", func() bool {
				return n.sessions.Load() == 0 && n.relaying.Load() == 0
			})
			_ = j.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := j.conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("the client's connection is still open (%v)", err)
			}
		})
	}
}

// The same interface can be offered again, as a client does when the broker
// comes back.
func TestInterfaceOfferedAgain(t *testing.T) {
	n := newFakeNet()
	dst := n.serve("93.184.216.34:80", echo)
	path, _ := startServer(t, Config{Network: n})
	j := startJob(t, path, vpnwire.Hello{})
	j.mustDial(dst)
	_ = j.conn.Close()
	eventually(t, "the session to end", func() bool { return n.sessions.Load() == 0 })

	plan, err := vpnwire.Offer(dialBroker(t, path), vpnwire.Hello{Address: j.plan.Address, Gateway: j.plan.Gateway}, j.tun, 10*time.Second)
	if err != nil || plan != j.plan {
		t.Fatalf("plan = %+v, %v; want %+v", plan, err, j.plan)
	}
	j.mustDial(dst)
}

// wantRefused offers an interface and expects the broker to say why not.
func wantRefused(t *testing.T, path string, h vpnwire.Hello, why string) {
	t.Helper()
	offer, kernel := tunPair(t)
	defer func() { _ = unix.Close(kernel) }()
	c := dialBroker(t, path)
	_, err := vpnwire.Offer(c, h, offer, 10*time.Second)
	var refused *vpnwire.ErrRefused
	if !errors.As(err, &refused) || !strings.Contains(refused.Reason, why) {
		t.Errorf("Offer: %v, want a refusal with %q", err, why)
	}
}

func TestRefusals(t *testing.T) {
	t.Run("user", func(t *testing.T) {
		n := newFakeNet()
		path, _ := startServer(t, Config{Network: n, AllowUID: func(uint32) bool { return false }})
		// The label does not speak for the user.
		wantRefused(t, path, vpnwire.Hello{Label: "root"}, "may not use")
		if n.refused.Load() != 1 || n.sessions.Load() != 0 {
			t.Errorf("%d refused, %d sessions", n.refused.Load(), n.sessions.Load())
		}
	})
	t.Run("logged seldom", func(t *testing.T) {
		lines := &countingHandler{}
		path, _ := startServer(t, Config{Network: newFakeNet(), AllowUID: func(uint32) bool { return false }, Logger: slog.New(lines)})
		for range 20 {
			wantRefused(t, path, vpnwire.Hello{}, "may not use")
		}
		if n := lines.n.Load(); n != 1 {
			t.Errorf("20 refusals in a row were logged in %d lines", n)
		}
	})
	t.Run("no exit", func(t *testing.T) {
		n := newFakeNet()
		n.noExit = errors.New("no exit for job traffic")
		path, _ := startServer(t, Config{Network: n})
		wantRefused(t, path, vpnwire.Hello{}, "no exit for job traffic")
	})
	t.Run("addresses", func(t *testing.T) {
		path, _ := startServer(t, Config{Network: newFakeNet()})
		gw := netip.MustParseAddr("10.1.0.1")
		for _, h := range []vpnwire.Hello{
			{Address: netip.MustParsePrefix("10.1.0.2/24")},
			{Address: netip.MustParsePrefix("10.1.0.1/24"), Gateway: gw},
			{Address: netip.MustParsePrefix("10.2.0.2/24"), Gateway: gw},
			{Address: netip.MustParsePrefix("127.0.0.2/8"), Gateway: netip.MustParseAddr("127.0.0.1")},
			{Address: netip.MustParsePrefix("fd00::2/64"), Gateway: netip.MustParseAddr("fd00::1")},
		} {
			wantRefused(t, path, h, "the")
		}
	})
	t.Run("hello", func(t *testing.T) {
		n := newFakeNet()
		path, _ := startServer(t, Config{Network: n})
		for _, tc := range []struct {
			name, msg string
			fds       int
			want      string
		}{
			{"no descriptor", `{"version":1}`, 0, "0 descriptors"},
			{"two descriptors", `{"version":1}`, 2, "2 descriptors"},
			{"version", `{"version":2}`, 1, "version 2"},
			{"not JSON", `GET / HTTP/1.0`, 1, "not readable"},
			{"too long", strings.Repeat("x", 5000), 1, "too long"},
		} {
			c := dialBroker(t, path)
			fds := make([]int, tc.fds)
			for i := range fds {
				var err error
				if fds[i], err = unix.Dup(1); err != nil {
					t.Fatal(err)
				}
			}
			var oob []byte
			if len(fds) > 0 {
				oob = unix.UnixRights(fds...)
			}
			_, _, err := c.WriteMsgUnix([]byte(tc.msg+"\n"), oob, nil)
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			got, _ := io.ReadAll(c)
			if !strings.Contains(string(got), tc.want) {
				t.Errorf("%s: answered %q, want %q", tc.name, got, tc.want)
			}
		}
		eventually(t, "every refusal to be counted", func() bool { return n.refused.Load() == 5 })
	})
}

func TestSessionCaps(t *testing.T) {
	t.Run("total", func(t *testing.T) {
		path, _ := startServer(t, Config{Network: newFakeNet(), MaxSessions: 1})
		j := startJob(t, path, vpnwire.Hello{})
		wantRefused(t, path, vpnwire.Hello{}, "most this broker allows")
		_ = j.conn.Close()
		eventually(t, "room for another", func() bool {
			offer, kernel := tunPair(t)
			defer func() { _ = unix.Close(kernel) }()
			_, err := vpnwire.Offer(dialBroker(t, path), vpnwire.Hello{}, offer, 10*time.Second)
			return err == nil
		})
	})
	t.Run("per user", func(t *testing.T) {
		users := make(chan uint32, 3)
		path, _ := startServer(t, Config{Network: newFakeNet(), MaxSessionsPerUser: 1,
			AllowUID: func(uint32) bool { return true },
			peerUID:  func(syscallConner) (uint32, error) { return <-users, nil }})
		users <- 1001
		startJob(t, path, vpnwire.Hello{})
		users <- 1001
		wantRefused(t, path, vpnwire.Hello{}, "the most one user may")
		users <- 1002
		startJob(t, path, vpnwire.Hello{})
	})
	t.Run("flows", func(t *testing.T) {
		n := newFakeNet()
		dst := n.serve("93.184.216.34:80", echo)
		path, _ := startServer(t, Config{Network: n, MaxFlows: 2})
		j, other := startJob(t, path, vpnwire.Hello{}), startJob(t, path, vpnwire.Hello{})
		first := j.mustDial(dst)
		j.mustDial(dst)
		if _, err := j.dial(dst); err == nil {
			t.Error("a third flow opened past a cap of 2")
		}
		other.mustDial(dst) // the cap is each session's own
		_ = first.Close()
		eventually(t, "room for another flow", func() bool { _, err := j.dial(dst); return err == nil })
	})
}

func TestUDP(t *testing.T) {
	n := newFakeNet()
	n.udp = func(dst netip.AddrPort, c net.Conn) {
		if dst.String() != "93.184.216.34:123" {
			_ = c.Close()
			return
		}
		echo(c)
	}
	path, _ := startServer(t, Config{Network: n})
	j := startJob(t, path, vpnwire.Hello{})
	c := j.dialUDP(netip.MustParseAddrPort("93.184.216.34:123"))
	// Sizes cross whole and apart. Larger than the MTU is fragmented.
	for _, size := range []int{1, 1400, 40000} {
		sent := make([]byte, size)
		_, _ = rand.Read(sent)
		if _, err := c.Write(sent); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 1<<16)
		if k, err := c.Read(got); err != nil || !bytes.Equal(got[:k], sent) {
			t.Fatalf("echoed %d bytes of %d, err %v", k, size, err)
		}
	}
}

// rawJob is a job that writes its own packets.
func rawJob(t *testing.T, path string) (send func([]byte), recv func() []byte) {
	t.Helper()
	offer, kernel := tunPair(t)
	t.Cleanup(func() { _ = unix.Close(kernel) })
	if _, err := vpnwire.Offer(dialBroker(t, path), vpnwire.Hello{}, offer, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	tv := unix.NsecToTimeval((10 * time.Second).Nanoseconds())
	if err := unix.SetsockoptTimeval(kernel, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		t.Fatal(err)
	}
	send = func(p []byte) {
		if err := unix.Send(kernel, p, 0); err != nil {
			t.Fatal(err)
		}
	}
	recv = func() []byte {
		buf := make([]byte, 1<<16)
		for {
			k, err := unix.Read(kernel, buf)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err != nil {
				t.Fatalf("reading the interface: %v", err)
			}
			return buf[:k]
		}
	}
	return send, recv
}

// ipv4Packet is an empty packet from the job to dst with room for n bytes.
func ipv4Packet(dst string, proto tcpip.TransportProtocolNumber, n int) []byte {
	p := make([]byte, header.IPv4MinimumSize+n)
	ip := header.IPv4(p)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(p)), TTL: 64, Protocol: uint8(proto),
		SrcAddr: tcpip.AddrFrom4(vpnwire.DefaultAddress.Addr().As4()),
		DstAddr: tcpip.AddrFrom4(netip.MustParseAddr(dst).As4())})
	ip.SetChecksum(^ip.CalculateChecksum())
	return p
}

func ping(dst string, seq uint16) []byte {
	p := ipv4Packet(dst, header.ICMPv4ProtocolNumber, header.ICMPv4MinimumSize)
	ic := header.ICMPv4(p[header.IPv4MinimumSize:])
	ic.SetType(header.ICMPv4Echo)
	ic.SetSequence(seq)
	ic.SetChecksum(^checksum.Checksum(ic, 0))
	return p
}

// The gateway answers pings. Nothing answers for a host that was not reached,
// and packets that are not IPv4 are ignored.
func TestPackets(t *testing.T) {
	path, _ := startServer(t, Config{Network: newFakeNet()})
	send, recv := rawJob(t, path)
	for _, p := range [][]byte{{0}, {0x45}, make([]byte, 20), bytes.Repeat([]byte{0x60}, 40),
		bytes.Repeat([]byte{0x4f}, 60), ping("93.184.216.34", 1), ping("10.77.0.9", 2), ping("127.0.0.1", 3)} {
		send(p)
	}
	send(ping("10.77.0.1", 4))
	ip := header.IPv4(recv())
	ic := header.ICMPv4(ip.Payload())
	if ip.SourceAddressSlice()[3] != 1 || ic.Type() != header.ICMPv4EchoReply || binary.BigEndian.Uint16(ic[6:]) != 4 {
		t.Errorf("first answer is % x, want the gateway's reply to ping 4", []byte(ip))
	}
}

// UDP that is not carried is refused, rather than lost: to anywhere when the
// exit has none, and to the job's own subnet whether it has or not.
func TestUDPRefused(t *testing.T) {
	for _, exitUDP := range []bool{false, true} {
		n := newFakeNet()
		dsts := []string{"10.77.0.9", "10.77.0.1"}
		if exitUDP {
			n.udp = func(_ netip.AddrPort, c net.Conn) { echo(c) }
		} else {
			dsts = append(dsts, "93.184.216.34")
		}
		path, _ := startServer(t, Config{Network: n})
		send, recv := rawJob(t, path)
		for _, dst := range dsts {
			p := ipv4Packet(dst, header.UDPProtocolNumber, header.UDPMinimumSize)
			header.UDP(p[header.IPv4MinimumSize:]).Encode(&header.UDPFields{SrcPort: 4000, DstPort: 123, Length: header.UDPMinimumSize})
			send(p)
			ip := header.IPv4(recv())
			ic := header.ICMPv4(ip.Payload())
			if ic.Type() != header.ICMPv4DstUnreachable || ic.Code() != header.ICMPv4PortUnreachable {
				t.Errorf("exit UDP %v: UDP to %s: answered % x, want port unreachable", exitUDP, dst, []byte(ip))
			}
		}
		n.mu.Lock()
		if len(n.flows) != 0 {
			t.Errorf("exit UDP %v: flows %v went to the exit", exitUDP, n.flows)
		}
		n.mu.Unlock()
	}
}

func TestClip(t *testing.T) {
	if got := clip("a\nb\x1b[0m"); got != "a?b?[0m" {
		t.Errorf("clip = %q", got)
	}
	if got := clip(strings.Repeat("x", 4000)); len(got) != 128 {
		t.Errorf("clip keeps %d bytes", len(got))
	}
}

// countingHandler counts the lines logged at warning or above.
type countingHandler struct{ n atomic.Int64 }

func (h *countingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *countingHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		h.n.Add(1)
	}
	return nil
}
func (h *countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingHandler) WithGroup(string) slog.Handler      { return h }
