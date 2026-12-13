package ccbserver

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/commands"
	cedarserver "github.com/htcondor/cedar/server"
)

// lockedStore is a memoryStore two successive broker processes can share: a
// broker that is restarted reloads what its predecessor stored.
type lockedStore struct {
	mu sync.Mutex
	m  *memoryStore
}

func newLockedStore() *lockedStore { return &lockedStore{m: newMemoryStore()} }

func (l *lockedStore) Load(ctx context.Context) ([]ReconnectRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.Load(ctx)
}
func (l *lockedStore) Put(r ReconnectRecord) { l.mu.Lock(); l.m.Put(r); l.mu.Unlock() }
func (l *lockedStore) Delete(id uint64)      { l.mu.Lock(); l.m.Delete(id); l.mu.Unlock() }
func (l *lockedStore) Close() error          { return nil }

// trackingListener remembers the connections it accepted, so a broker can be
// killed the way a process dies: every connection it holds closes at once.
type trackingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *trackingListener) closeAll() {
	_ = l.Close()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
}

// killableBroker is an outside CCB that can be killed and started again at the
// same address, keeping its reconnect records across the restart.
type killableBroker struct {
	t     *testing.T
	addr  string
	store *lockedStore
	mod   func(*Config)
	rec   *logCatcher

	ln     *trackingListener
	cancel context.CancelFunc
	done   chan struct{}
}

func startKillableBroker(t *testing.T, addr string, mod func(*Config)) *killableBroker {
	t.Helper()
	b := &killableBroker{t: t, addr: addr, store: newLockedStore(), mod: mod}
	b.start()
	t.Cleanup(b.kill)
	return b
}

func (b *killableBroker) start() {
	b.t.Helper()
	ln, err := net.Listen("tcp", b.addr)
	if err != nil {
		b.t.Fatal(err)
	}
	b.addr = ln.Addr().String()
	b.rec = &logCatcher{}
	cfg := Config{
		PublicAddress:  b.addr,
		Security:       plaintextSec(),
		RequestTimeout: 5 * time.Second,
		ReconnectStore: b.store,
		Logger:         slog.New(b.rec),
	}
	if b.mod != nil {
		b.mod(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		b.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.ln = &trackingListener{Listener: ln}
	b.cancel = cancel
	b.done = make(chan struct{})
	go func() {
		defer close(b.done)
		_ = srv.Serve(ctx, b.ln)
	}()
}

// kill stops the broker and closes every connection it holds. Idempotent.
func (b *killableBroker) kill() {
	if b.cancel == nil {
		return
	}
	b.cancel()
	b.ln.closeAll()
	<-b.done
	b.cancel = nil
}

// startMultiInside starts an inside CCB registered with every upstream in
// hops. mod, if set, adjusts the config before the server is built.
func startMultiInside(t *testing.T, hops []string, mod func(*Config)) (addr string, srv *Server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr = ln.Addr().String()
	cfg := Config{
		PublicAddress:  addr,
		Security:       plaintextSec(),
		RequestTimeout: 5 * time.Second,
		Upstream: &UpstreamConfig{
			BrokerAddrs:       hops,
			Security:          plaintextSec(),
			HeartbeatInterval: 30 * time.Second,
			ReconnectInterval: 200 * time.Millisecond,
		},
	}
	if mod != nil {
		mod(&cfg)
	}
	srv, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return addr, srv
}

// startTrackedEP registers a DC_NOP CEDAR server named name with brokerAddr
// and returns its advertised contact. Unlike startRegisteredCedarEP it closes
// the connections it served when the test ends, so nothing it relayed
// outlives the test.
func startTrackedEP(t *testing.T, brokerAddr, name string, served chan<- struct{}) string {
	t.Helper()
	srv := cedarserver.New(plaintextSec())
	srv.Handle(commands.DC_NOP, func(_ context.Context, _ *cedarserver.Conn) error {
		select {
		case served <- struct{}{}:
		default:
		}
		return cedarserver.KeepOpen() // see startRegisteredCedarEP
	})
	var mu sync.Mutex
	var conns []net.Conn
	lis := ccb.NewListener(ccb.ListenerConfig{
		BrokerAddr:        brokerAddr,
		Security:          plaintextSec(),
		Name:              name,
		HeartbeatInterval: 30 * time.Second,
		Handler: func(conn net.Conn, _ ccb.InboundMeta) {
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			_ = srv.ServeConn(context.Background(), conn)
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = lis.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	var contact string
	eventually(t, name+" to register", func() bool {
		contact = lis.Contact()
		return contact != ""
	})
	return contact
}

// contactList splits a registrant's contact into the CCB contacts it lists.
func contactList(t *testing.T, contact string) []addresses.CCBContact {
	t.Helper()
	var out []addresses.CCBContact
	for _, c := range strings.Fields(contact) {
		out = append(out, contactsFor(t, c)...)
	}
	return out
}

// reachEP runs an end-to-end DC_NOP to the registrant behind contacts and
// waits for it to be served.
func reachEP(t *testing.T, contacts []addresses.CCBContact, served <-chan struct{}) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := ccb.Dial(ctx, contacts, ccb.DialOptions{
		Security: plaintextSec(),
		Timeout:  12 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := endToEndDCNop(ctx, conn, contacts[0].Raw); err != nil {
		return fmt.Errorf("DC_NOP: %w", err)
	}
	select {
	case <-served:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("the registrant never served the DC_NOP")
	}
}

// eventually polls cond until it holds or the deadline passes.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func hopState(srv *Server, i int) UpstreamStatus { return srv.UpstreamStatus()[i] }

// targetRegisteredAt returns when the inside broker's registration for the
// named registrant began, or the zero time if it has none.
func targetRegisteredAt(srv *Server, name string) time.Time {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	for _, tg := range srv.targets {
		if tg.name == name {
			return tg.registeredAt
		}
	}
	return time.Time{}
}

// checkNoLeaks fails the test if goroutines started during it are still
// running once everything it started has been stopped. Register it first, so
// it runs after every other cleanup.
func checkNoLeaks(t *testing.T) {
	t.Helper()
	base := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(10 * time.Second)
		for runtime.NumGoroutine() > base {
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				n := runtime.Stack(buf, true)
				t.Errorf("%d goroutines running after the test, %d before:\n%s", runtime.NumGoroutine(), base, buf[:n])
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

// TestSplitNextHops covers the CCB_OUTBOUND_NEXT_HOP list syntax.
func TestSplitNextHops(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"ccb.example.org:9618", []string{"ccb.example.org:9618"}},
		{"<a.example.org:9618>", []string{"<a.example.org:9618>"}},
		{"a:1 b:2", []string{"a:1", "b:2"}},
		{" a:1 ,  b:2,c:3 ", []string{"a:1", "b:2", "c:3"}},
		{"wss://a.example.org/ccb/tunnel, tcp://b:9700", []string{"wss://a.example.org/ccb/tunnel", "tcp://b:9700"}},
		{"cmd:ssh -W ccb.example.org:9700 bastion.site.edu", []string{"cmd:ssh -W ccb.example.org:9700 bastion.site.edu"}},
		{"wss://a/ccb/tunnel cmd:ssh -J j1,j2 -W ccb:9700 bastion", []string{"wss://a/ccb/tunnel", "cmd:ssh -J j1,j2 -W ccb:9700 bastion"}},
		{"stdio:", []string{"stdio:"}},
		{"fs:/gpfs/pool/ccb-tunnel", []string{"fs:/gpfs/pool/ccb-tunnel"}},
	} {
		if got := SplitNextHops(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("SplitNextHops(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestMultiHopOrder checks which next hop an outbound request tries first:
// the hops whose upstream registration is up and that are not demoted, in
// configured order, then the demoted ones, then the ones that are down.
func TestMultiHopOrder(t *testing.T) {
	hops := []hopTransport{{broker: "a"}, {broker: "b"}, {broker: "c"}}
	for _, tc := range []struct {
		up      []string
		demoted []string
		want    []string
	}{
		{[]string{"a", "b", "c"}, nil, []string{"a", "b", "c"}},
		{[]string{"b", "c"}, nil, []string{"b", "c", "a"}},
		{[]string{"c"}, nil, []string{"c", "a", "b"}},
		{nil, nil, []string{"a", "b", "c"}},
		{[]string{"a", "b", "c"}, []string{"a"}, []string{"b", "c", "a"}},
		{[]string{"a", "b"}, []string{"a"}, []string{"b", "a", "c"}},
		{[]string{"a", "b", "c"}, []string{"a", "b"}, []string{"c", "a", "b"}},
	} {
		m := newMultiHopTransport(hops, func(addr string) bool { return slices.Contains(tc.up, addr) }, 0, 0, 0)
		for _, d := range tc.demoted {
			m.demote(d)
		}
		var got []string
		for _, h := range m.order() {
			got = append(got, h.broker)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("up=%v demoted=%v: order %v, want %v", tc.up, tc.demoted, got, tc.want)
		}
	}
}

// TestTunnelFailoverInbound is the active-active inbound tunnel: an inside CCB
// registered with two outside CCBs hands its registrant a contact through
// each. Either path reaches the registrant; with one outside CCB dead the
// other carries the rendezvous; an outside CCB that comes back is used again;
// and the registrant never registers again through any of it.
func TestTunnelFailoverInbound(t *testing.T) {
	checkNoLeaks(t)
	a := startKillableBroker(t, "127.0.0.1:0", nil)
	b := startKillableBroker(t, "127.0.0.1:0", nil)
	readyFile := filepath.Join(t.TempDir(), "ccb_tunnel_ready")
	insideAddr, inside := startMultiInside(t, []string{a.addr, b.addr}, func(c *Config) {
		c.Upstream.ReadyFile = readyFile
	})
	waitReady(t, inside, "inside")

	tcs := inside.TunnelContacts()
	if len(tcs) != 2 || !strings.HasPrefix(tcs[0], a.addr+"#") || !strings.HasPrefix(tcs[1], b.addr+"#") {
		t.Fatalf("tunnel contacts %q, want one through %s then one through %s", tcs, a.addr, b.addr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if got, err := ccb.GetTunnelAddress(ctx, insideAddr, plaintextSec(), "MASTER"); err != nil || got != strings.Join(tcs, " ") {
		t.Fatalf("CCB_GET_TUNNEL_ADDRESS = %q, %v; want %q", got, err, strings.Join(tcs, " "))
	}
	if data, err := os.ReadFile(readyFile); err != nil || strings.TrimSpace(string(data)) != strings.Join(tcs, " ") {
		t.Fatalf("ready file = %q, %v; want %q", data, err, strings.Join(tcs, " "))
	}

	served := make(chan struct{}, 1)
	epContact := startTrackedEP(t, insideAddr, "tunneled-ep", served)
	contacts := contactList(t, epContact)
	if len(contacts) != 2 {
		t.Fatalf("registrant contact %q lists %d contacts, want 2", epContact, len(contacts))
	}
	for i, c := range contacts {
		if !strings.HasPrefix(c.Raw, tcs[i]+"#") {
			t.Fatalf("contact %d %q does not nest through %q", i, c.Raw, tcs[i])
		}
	}
	registeredAt := targetRegisteredAt(inside, "tunneled-ep")

	// Each path on its own.
	for i, c := range contacts {
		if err := reachEP(t, []addresses.CCBContact{c}, served); err != nil {
			t.Fatalf("via upstream %d (%s): %v", i, c.Raw, err)
		}
	}

	// Outside CCB A dies. The registrant's contact still reaches it, through B.
	a.kill()
	eventually(t, "the inside CCB to notice upstream A is gone", func() bool {
		return hopState(inside, 0).State == UpstreamDisconnected
	})
	if err := reachEP(t, contacts, served); err != nil {
		t.Fatalf("with outside CCB A dead: %v", err)
	}
	if err := reachEP(t, contacts[:1], served); err == nil {
		t.Fatal("reached the registrant through dead outside CCB A; the failover test proves nothing")
	}

	// A registrant arriving while A is down still gets A's contact: A keeps
	// this broker's id when the registration resumes.
	served2 := make(chan struct{}, 1)
	ep2Contact := startTrackedEP(t, insideAddr, "tunneled-ep-2", served2)
	if n := len(contactList(t, ep2Contact)); n != 2 {
		t.Fatalf("registrant arriving with A down got %q (%d contacts), want 2", ep2Contact, n)
	}

	// A comes back, keeping its records; the inside CCB re-registers with the
	// same contact. Then B dies, and A carries the rendezvous.
	a.start()
	eventually(t, "the inside CCB to re-register with A", func() bool {
		st := hopState(inside, 0)
		return st.State == UpstreamConnected && st.Reconnects >= 1
	})
	if got := hopState(inside, 0).Contact; got != tcs[0] {
		t.Fatalf("upstream A's contact changed across its restart: %q, was %q", got, tcs[0])
	}
	b.kill()
	eventually(t, "the inside CCB to notice upstream B is gone", func() bool {
		return hopState(inside, 1).State == UpstreamDisconnected
	})
	if err := reachEP(t, contacts, served); err != nil {
		t.Fatalf("with B dead and A back: %v", err)
	}
	if err := reachEP(t, contactList(t, ep2Contact), served2); err != nil {
		t.Fatalf("registrant that arrived while A was down, with B dead and A back: %v", err)
	}

	if got := targetRegisteredAt(inside, "tunneled-ep"); !got.Equal(registeredAt) {
		t.Fatalf("the registrant registered again (at %v, first at %v)", got, registeredAt)
	}
}

// TestTunnelFailoverOutbound: an inside CCB with two next hops forwards an
// outbound request to the first one that is up, moves on to the second when the
// first refuses, and keeps relaying when the first dies.
func TestTunnelFailoverOutbound(t *testing.T) {
	checkNoLeaks(t)
	targetIP := nonLoopbackIPv4(t)
	served := make(chan struct{}, 1)
	targetAddr, stopTgt := startCedarDialTarget(t, targetIP, served)
	defer stopTgt()

	// A is up but refuses this target; B relays it.
	a := startKillableBroker(t, "127.0.0.1:0", func(c *Config) {
		c.OutboundProxy = true
		c.OutboundTargetAllowlist = []string{"192.0.2.0/24"}
	})
	b := startKillableBroker(t, "127.0.0.1:0", func(c *Config) {
		c.OutboundProxy = true
		c.OutboundTargetAllowlist = []string{targetIP + "/32"}
	})
	hops := []string{a.addr, b.addr}
	insideAddr, inside := startMultiInside(t, hops, func(c *Config) {
		c.OutboundProxy = true
		c.OutboundNextHops = hops
		c.OutboundNextHopSecurity = plaintextSec()
	})
	waitReady(t, inside, "inside")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := outboundDCNop(ctx, insideAddr, "<"+targetAddr+">"); err != nil {
		a.rec.dump(t, "A")
		b.rec.dump(t, "B")
		t.Fatalf("outbound through two next hops, the first refusing: %v", err)
	}
	<-served
	if !a.rec.saw("proxy-connect target unreachable") {
		t.Fatal("next hop A was never asked: the request did not go to the first hop that is up")
	}
	if !b.rec.saw("proxy-connect splice established") {
		t.Fatal("next hop B did not relay the request")
	}

	// A dies: the relay goes straight to B.
	a.kill()
	eventually(t, "the inside CCB to notice upstream A is gone", func() bool {
		return hopState(inside, 0).State == UpstreamDisconnected
	})
	if err := outboundDCNop(ctx, insideAddr, "<"+targetAddr+">"); err != nil {
		t.Fatalf("outbound with next hop A dead: %v", err)
	}
	<-served
}

// TestTunnelFailoverCarrierHop mixes a TCP upstream with a WebSocket carrier
// upstream: each gets its own registration, and the registrant stays reachable
// over the carrier when the TCP upstream dies.
func TestTunnelFailoverCarrierHop(t *testing.T) {
	checkNoLeaks(t)
	a := startKillableBroker(t, "127.0.0.1:0", nil)

	carrierURL, carrierLn := heldCarrier(t, "ws")
	verify := func(_ context.Context, tok string) (string, error) {
		if tok == "insider-token" {
			return "inside@pool", nil
		}
		return "", fmt.Errorf("bad token")
	}
	b := startKillableBroker(t, "127.0.0.1:0", func(c *Config) {
		c.CarrierListen = carrierURL
		c.CarrierInner = carrierLn
		c.CarrierTokenVerify = verify
	})

	insideAddr, inside := startMultiInside(t, []string{a.addr, carrierURL}, func(c *Config) {
		c.CarrierToken = "insider-token"
	})
	waitReady(t, inside, "inside")
	tcs := inside.TunnelContacts()
	if len(tcs) != 2 || !strings.HasPrefix(tcs[0], a.addr+"#") || !strings.HasPrefix(tcs[1], b.addr+"#") {
		t.Fatalf("tunnel contacts %q, want one through %s then one through the carrier's broker %s", tcs, a.addr, b.addr)
	}

	served := make(chan struct{}, 1)
	epContact := startTrackedEP(t, insideAddr, "tunneled-ep", served)
	contacts := contactList(t, epContact)
	if len(contacts) != 2 {
		t.Fatalf("registrant contact %q lists %d contacts, want 2", epContact, len(contacts))
	}
	if err := reachEP(t, contacts[1:], served); err != nil {
		t.Fatalf("via the carrier upstream: %v", err)
	}
	a.kill()
	eventually(t, "the inside CCB to notice upstream A is gone", func() bool {
		return hopState(inside, 0).State == UpstreamDisconnected
	})
	if err := reachEP(t, contacts, served); err != nil {
		t.Fatalf("with the TCP upstream dead: %v", err)
	}
	if st := hopState(inside, 1); st.State != UpstreamConnected {
		t.Fatalf("the carrier upstream is %s, want registered", st.State)
	}
}

// TestTunnelReadyWaitsForEveryUpstream: WaitTunnelReady holds while an
// upstream has yet to register, so registrants arriving at startup get a
// contact through every upstream.
func TestTunnelReadyWaitsForEveryUpstream(t *testing.T) {
	checkNoLeaks(t)
	a := startKillableBroker(t, "127.0.0.1:0", nil)
	// B's address is reserved, then B is killed before the inside CCB starts.
	b := startKillableBroker(t, "127.0.0.1:0", nil)
	b.kill()

	_, inside := startMultiInside(t, []string{a.addr, b.addr}, func(c *Config) {
		c.Upstream.SettleTime = time.Hour
	})
	eventually(t, "upstream A to register", func() bool {
		return len(inside.TunnelContacts()) == 1
	})
	select {
	case <-inside.tunnelReady:
		t.Fatal("tunnel-ready with upstream B never registered")
	default:
	}
	b.start()
	waitReady(t, inside, "inside")
	if n := len(inside.TunnelContacts()); n != 2 {
		t.Fatalf("%d tunnel contacts once ready, want 2", n)
	}
}

// TestTunnelReadySettles: with an upstream that never registers, the inside
// CCB is ready SettleTime after the first one did, and hands out the contacts
// it has.
func TestTunnelReadySettles(t *testing.T) {
	checkNoLeaks(t)
	a := startKillableBroker(t, "127.0.0.1:0", nil)
	b := startKillableBroker(t, "127.0.0.1:0", nil)
	b.kill()

	insideAddr, inside := startMultiInside(t, []string{a.addr, b.addr}, func(c *Config) {
		c.Upstream.SettleTime = 100 * time.Millisecond
	})
	waitReady(t, inside, "inside")
	served := make(chan struct{}, 1)
	epContact := startTrackedEP(t, insideAddr, "tunneled-ep", served)
	if n := len(contactList(t, epContact)); n != 1 {
		t.Fatalf("registrant contact %q, want just the one through A", epContact)
	}
	if err := reachEP(t, contactList(t, epContact), served); err != nil {
		t.Fatal(err)
	}
	if st := hopState(inside, 1); st.State != UpstreamConnecting {
		t.Fatalf("upstream B is %s, want connecting", st.State)
	}
}

// TestTunnelThroughAnInsideCCBWithTwoUpstreams: an inside CCB whose own
// upstream is an inside CCB with two upstreams receives a list as its one
// tunnel contact, and stamps every path in it.
func TestTunnelThroughAnInsideCCBWithTwoUpstreams(t *testing.T) {
	checkNoLeaks(t)
	a := startKillableBroker(t, "127.0.0.1:0", nil)
	b := startKillableBroker(t, "127.0.0.1:0", nil)
	middleAddr, middle := startMultiInside(t, []string{a.addr, b.addr}, nil)
	waitReady(t, middle, "middle")
	insideAddr, inside := startMultiInside(t, []string{middleAddr}, nil)
	waitReady(t, inside, "inside")

	if n := len(inside.TunnelContacts()); n != 2 {
		t.Fatalf("inside tunnel contacts %q, want two paths", inside.TunnelContacts())
	}
	served := make(chan struct{}, 1)
	epContact := startTrackedEP(t, insideAddr, "tunneled-ep", served)
	contacts := contactList(t, epContact)
	if len(contacts) != 2 {
		t.Fatalf("registrant contact %q, want two paths", epContact)
	}
	for _, c := range contacts {
		if strings.Count(c.Raw, "#") != 3 {
			t.Fatalf("contact %q is not three hops deep", c.Raw)
		}
		if err := reachEP(t, []addresses.CCBContact{c}, served); err != nil {
			t.Fatalf("via %s: %v", c.Raw, err)
		}
	}
}

// TestStatsAdListsEveryUpstream: an inside CCB with two upstreams publishes an
// entry for each in its collector ad, in configured order, and the entry for
// an upstream that goes down follows it, as UpstreamStatus does.
func TestStatsAdListsEveryUpstream(t *testing.T) {
	a := startKillableBroker(t, "127.0.0.1:0", nil)
	b := startKillableBroker(t, "127.0.0.1:0", nil)
	_, inside := startMultiInside(t, []string{a.addr, b.addr}, nil)
	waitReady(t, inside, "inside")
	tcs := inside.TunnelContacts()

	waitStat(t, inside, "CCBUpstreamsConnected", 2)
	ad := statsAd(inside)
	if n := adInt(t, ad, "CCBUpstreamsConfigured"); n != 2 {
		t.Errorf("CCBUpstreamsConfigured = %d, want 2", n)
	}
	entries := func() []*classad.ClassAd {
		t.Helper()
		list, err := statsAd(inside).EvaluateAttr("CCBUpstreams").ListValue()
		if err != nil || len(list) != 2 {
			t.Fatalf("CCBUpstreams = %v, %v; want two entries", list, err)
		}
		out := make([]*classad.ClassAd, len(list))
		for i, v := range list {
			if out[i], err = v.ClassAdValue(); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	for i, u := range entries() {
		addr := []string{a.addr, b.addr}[i]
		if s, _ := u.EvaluateAttrString("Address"); s != addr {
			t.Errorf("entry %d Address = %q, want %q", i, s, addr)
		}
		if s, _ := u.EvaluateAttrString("State"); s != UpstreamConnected {
			t.Errorf("entry %d State = %q, want %q", i, s, UpstreamConnected)
		}
		if s, _ := u.EvaluateAttrString("Contact"); s != tcs[i] {
			t.Errorf("entry %d Contact = %q, want %q", i, s, tcs[i])
		}
	}

	a.kill()
	waitStat(t, inside, "CCBUpstreamsConnected", 1)
	u := entries()
	if s, _ := u[0].EvaluateAttrString("State"); s != UpstreamDisconnected {
		t.Errorf("the killed upstream's State = %q, want %q", s, UpstreamDisconnected)
	}
	if s, _ := u[1].EvaluateAttrString("State"); s != UpstreamConnected {
		t.Errorf("the live upstream's State = %q, want %q", s, UpstreamConnected)
	}
	if st := hopState(inside, 0).State; st != UpstreamDisconnected {
		t.Errorf("UpstreamStatus for the killed upstream = %q, want %q", st, UpstreamDisconnected)
	}
}
