package ccbserver

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/message"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/cedar/stream"
)

// bubbleBroker is a broker served over in-memory pipes, so a test can run
// it inside a synctest bubble and move time by hours. Each connection
// reports the address the test chooses, which is what the limits and
// lockouts key on.
type bubbleBroker struct {
	t       *testing.T
	srv     *Server
	journal *fakeJournal
	log     *logCatcher
	ctx     context.Context

	mu    sync.Mutex
	port  int
	conns map[string][]net.Conn // the broker's end of each connection, by peer
}

func newBubbleBroker(t *testing.T, lim Limits, mods ...func(*Config)) *bubbleBroker {
	t.Helper()
	b := &bubbleBroker{t: t, journal: &fakeJournal{}, log: &logCatcher{}, port: 30000, conns: map[string][]net.Conn{}}
	cfg := Config{
		PublicAddress:  "192.0.2.100:9618",
		Security:       plaintextSec(),
		RequestTimeout: 30 * time.Second,
		Limits:         lim,
		Logger:         slog.New(b.log),
		LockoutJournal: b.journal,
		// The scenarios register without credentials and are about what a
		// registration's vouching does, not who may vouch.
		anyIdentityVouches: true,
	}
	for _, mod := range mods {
		mod(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		synctest.Wait()
	})
	srv.StartBackground(ctx)
	b.srv, b.ctx = srv, ctx
	return b
}

// dial opens a connection to the broker from ip.
func (b *bubbleBroker) dial(ip string) net.Conn {
	client, server := net.Pipe()
	b.mu.Lock()
	b.port++
	port := b.port
	b.conns[ip] = append(b.conns[ip], server)
	b.mu.Unlock()
	go func() {
		_ = b.srv.srv.ServeConn(b.ctx, addrConn{Conn: server, remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: port}})
	}()
	return client
}

// drop closes every connection the broker holds from ip, as a NAT that
// restarts does.
func (b *bubbleBroker) drop(ip string) {
	b.mu.Lock()
	conns := b.conns[ip]
	b.conns[ip] = nil
	b.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// dialer is a ccb.BrokerDialer for daemons at ip.
func (b *bubbleBroker) dialer(ip string) ccb.BrokerDialer {
	return func(context.Context, string) (net.Conn, error) { return b.dial(ip), nil }
}

// register starts a daemon at ip registered with the broker, reconnecting
// every reconnect (as HTCondor's CCB_RECONNECT_TIME) after its registration
// drops. It runs until stop.
func (b *bubbleBroker) register(ip, name string, reconnect time.Duration) (l *ccb.Listener, stop func()) {
	l = ccb.NewListener(ccb.ListenerConfig{
		BrokerAddr:        b.srv.cfg.PublicAddress,
		Security:          plaintextSec(),
		Name:              name,
		HeartbeatInterval: 20 * time.Minute,
		ReconnectInterval: reconnect,
		Dial:              b.dialer(ip),
		Handler:           func(c net.Conn, _ ccb.InboundMeta) { _ = c.Close() },
	})
	ctx, cancel := context.WithCancel(b.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = l.Run(ctx)
	}()
	return l, func() {
		cancel()
		<-done
	}
}

// send writes raw bytes from ip and closes, as a scanner does.
func (b *bubbleBroker) send(ip string, data []byte) {
	c := b.dial(ip)
	_, _ = c.Write(data)
	_ = c.Close()
	synctest.Wait()
}

// sendCommand sends a raw CEDAR command integer with no handshake.
func (b *bubbleBroker) sendCommand(ip string, cmd int) {
	c := b.dial(ip)
	msg := message.NewMessageForStream(stream.NewStream(c))
	_ = msg.PutInt(context.Background(), cmd)
	_ = msg.FinishMessage(context.Background())
	_ = c.Close()
	synctest.Wait()
}

// reverseConnect sends a CCB_REVERSE_CONNECT for a connect id the broker
// is not waiting on.
func (b *bubbleBroker) reverseConnect(ip string) {
	c := b.dial(ip)
	_ = ccb.WriteReverseConnect(context.Background(), stream.NewStream(c), "no-such-id", "1", "<203.0.113.250:1>")
	_ = c.Close()
	synctest.Wait()
}

// refused reports whether a connection from ip is refused at accept.
func (b *bubbleBroker) refused(ip string) bool {
	release, err := b.srv.AdmitConnection(addrConn{remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 1}})
	if release != nil {
		release()
	}
	return err != nil
}

// reasons is what ip has been scored for on t since its bucket was last
// empty.
func (b *bubbleBroker) reasons(ip string, t track) map[string]int {
	r := b.srv.limits.rep
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.sources[srcKey{defaultClassName, ip}]
	if st == nil {
		return nil
	}
	out := map[string]int{}
	for k, v := range st.tracks[t].reasons {
		out[k] = v
	}
	return out
}

func (b *bubbleBroker) level(ip string, t track) float64 {
	r := b.srv.limits.rep
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.sources[srcKey{defaultClassName, ip}]; st != nil {
		return st.tracks[t].level
	}
	return 0
}

func (b *bubbleBroker) details(ip string, t track) map[string]int {
	r := b.srv.limits.rep
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.sources[srcKey{defaultClassName, ip}]
	if st == nil {
		return nil
	}
	out := map[string]int{}
	for k, v := range st.tracks[t].details {
		out[k] = v
	}
	return out
}

// inject delivers e to the broker's audit hook as cedar would, for events a
// test cannot provoke without real credentials.
func (b *bubbleBroker) inject(e audit.Event) {
	b.srv.srv.Audit(context.Background(), e)
}

// registrations counts the daemons registered from ip.
func (b *bubbleBroker) registrations() int {
	b.srv.mu.Lock()
	defer b.srv.mu.Unlock()
	return len(b.srv.targets)
}

var (
	cedarFrameHeader = []byte{0x01, 0x00, 0x00, 0x00, 0x10}
	tlsClientHello   = []byte{0x16, 0x03, 0x01, 0x00, 0xf8, 0x01, 0x00, 0x00, 0xf4, 0x03, 0x03}
)

// TestOpeningClassification: what a peer sends first, through cedar's real
// command server, lands on the right track for the right reason.
func TestOpeningClassification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleBroker(t, lockoutLimits(BanEnforce))

		// The two that wait for the handshake deadline go first, so nothing
		// else drains while they wait.
		silent := b.dial("203.0.113.1")
		stalled := b.dial("203.0.113.2")
		if _, err := stalled.Write(cedarFrameHeader); err != nil {
			t.Fatal(err)
		}
		time.Sleep(cedarserverHandshakeDeadline)
		synctest.Wait()
		_ = silent.Close()
		_ = stalled.Close()

		b.send("203.0.113.3", nil)
		b.send("203.0.113.4", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		b.send("203.0.113.5", tlsClientHello)
		b.send("203.0.113.6", []byte("SSH-2.0-OpenSSH_9.6\r\n"))
		b.send("203.0.113.7", cedarFrameHeader)
		b.sendCommand("203.0.113.8", 99999)
		b.reverseConnect("203.0.113.9")
		_, stop := b.register("203.0.113.10", "startd", time.Minute)
		time.Sleep(time.Second)
		synctest.Wait()
		stop()

		for _, tc := range []struct {
			ip     string
			reason string
			level  float64
			detail string
		}{
			{"203.0.113.1", reasonSilent, 2, ""},
			{"203.0.113.2", reasonStalled, 1, ""},
			{"203.0.113.3", "", 0, ""}, // a zero-byte connection weighs 0 by default
			{"203.0.113.4", reasonNonCEDAR, 5, "http"},
			{"203.0.113.5", reasonNonCEDAR, 5, "tls"},
			{"203.0.113.6", reasonNonCEDAR, 5, "ssh"},
			{"203.0.113.7", reasonPartial, 1, ""},
			{"203.0.113.8", reasonUnknownCommand, 1, ""},
			{"203.0.113.9", reasonUnknownReverse, 1, ""},
			{"203.0.113.10", "", 0, ""}, // a daemon registering
		} {
			got := b.reasons(tc.ip, trackProbe)
			if tc.reason == "" {
				if len(got) != 0 || len(b.reasons(tc.ip, trackAuth)) != 0 {
					t.Errorf("%s scored %v", tc.ip, got)
				}
				continue
			}
			if len(got) != 1 || got[tc.reason] != 1 || b.level(tc.ip, trackProbe) != tc.level {
				t.Errorf("%s: probe reasons %v level %g, want %s at %g", tc.ip, got, b.level(tc.ip, trackProbe), tc.reason, tc.level)
			}
			if d := b.details(tc.ip, trackProbe); tc.detail != "" && d[tc.detail] != 1 {
				t.Errorf("%s: fingerprints %v, want %s", tc.ip, d, tc.detail)
			}
		}
		if b.refused("203.0.113.10") {
			t.Error("a registered daemon's source was refused")
		}
	})
}

// cedarserverHandshakeDeadline is how long cedar's server waits for a
// connection to reach its handler.
const cedarserverHandshakeDeadline = cedarserver.DefaultHandshakeDeadline

// TestHookTeesTheExistingHook: lockout scoring goes in front of the hook a
// daemon installed for its journal, which still sees every event.
func TestHookTeesTheExistingHook(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, err := New(Config{PublicAddress: "192.0.2.100:9618", Security: plaintextSec(),
			Limits: lockoutLimits(BanEnforce), Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var journaled []audit.Event
		srv.CommandServer().Audit = func(_ context.Context, e audit.Event) {
			mu.Lock()
			journaled = append(journaled, e)
			mu.Unlock()
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); synctest.Wait() }()
		srv.StartBackground(ctx)
		for range 4 {
			client, server := net.Pipe()
			go func() {
				_ = srv.CommandServer().ServeConn(ctx, addrConn{Conn: server, remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.1"), Port: 1}})
			}()
			_, _ = client.Write([]byte("GET / HTTP/1.1\r\n"))
			_ = client.Close()
			synctest.Wait()
		}
		mu.Lock()
		n := len(journaled)
		mu.Unlock()
		if n != 4 {
			t.Errorf("the existing hook saw %d events, want 4", n)
		}
		if srv.limits.rep.lockoutCount() != 1 {
			t.Error("4 banner grabs did not lock the source out")
		}
	})
}

// TestScenarioNATStorm: a site's NAT restarts and every registration
// behind it drops and reconnects at once, into the rate limits. That is
// refused and retried, never scored.
func TestScenarioNATStorm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const nat, daemons = "198.51.100.7", 300
		l := lockoutLimits(BanEnforce)
		l.Default.Register = Rate{PerSecond: 5, Burst: 50}
		l.Default.MaxPending = 64
		b := newBubbleBroker(t, l)
		var stops []func()
		for i := range daemons {
			_, stop := b.register(nat, fmt.Sprintf("startd-%d", i), time.Minute)
			stops = append(stops, stop)
		}
		defer func() {
			for _, s := range stops {
				s()
			}
		}()
		advanceUntil(t, 30*time.Minute, func() bool { return b.registrations() == daemons })
		// Past VouchTime, so only live registrations vouch for the NAT.
		time.Sleep(2 * time.Hour)
		b.drop(nat)
		synctest.Wait()
		advanceUntil(t, 30*time.Minute, func() bool { return b.registrations() == daemons })

		if !b.log.saw("rate limit refusing") {
			t.Fatal("the storm never reached the rate limits, so this proves nothing")
		}
		if b.srv.limits.rep.lockoutCount() != 0 || len(b.journal.lockouts()) != 0 {
			t.Errorf("the storm produced lockouts or records: %+v", b.journal.lockouts())
		}
		if b.level(nat, trackAuth) != 0 || b.level(nat, trackProbe) != 0 {
			t.Errorf("the storm was scored: probe %v auth %v", b.reasons(nat, trackProbe), b.reasons(nat, trackAuth))
		}
	})
}

// advanceUntil advances time a second at a time until cond holds.
func advanceUntil(t *testing.T, limit time.Duration, cond func() bool) {
	t.Helper()
	for waited := time.Duration(0); !cond(); waited += time.Second {
		if waited > limit {
			t.Fatalf("not within %s", limit)
		}
		time.Sleep(time.Second)
		synctest.Wait()
	}
}

// TestScenarioBrokerRestart: after a restart every client's first
// connection fails to resume a session the broker no longer has. That
// scores nothing.
func TestScenarioBrokerRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleBroker(t, lockoutLimits(BanEnforce))
		for i := range 2000 {
			b.inject(audit.Event{Type: audit.SessionResumeFailed, Outcome: audit.Failure,
				Reason: audit.ReasonSessionNotFound, Stage: audit.StageResume,
				Peer: fmt.Sprintf("198.51.100.7:%d", 1024+i)})
		}
		if len(b.reasons("198.51.100.7", trackAuth)) != 0 || b.srv.limits.rep.lockoutCount() != 0 {
			t.Error("session_not_found was scored")
		}
	})
}

// TestScenarioMixedNAT: a NAT whose registrations are live, with some of its
// daemons failing on bad credentials, is noted once an hour and never
// locked out.
func TestScenarioMixedNAT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const nat = "198.51.100.7"
		b := newBubbleBroker(t, lockoutLimits(BanEnforce))
		var stops []func()
		for i := range 100 {
			_, stop := b.register(nat, fmt.Sprintf("startd-%d", i), time.Minute)
			stops = append(stops, stop)
		}
		defer func() {
			for _, s := range stops {
				s()
			}
		}()
		advanceUntil(t, 5*time.Minute, func() bool { return b.registrations() == 100 })
		// 5 more daemons with bad tokens, retrying every minute for 59 minutes.
		for range 59 {
			for range 5 {
				b.inject(authFail(nat))
			}
			time.Sleep(time.Minute)
		}
		if b.srv.limits.rep.lockoutCount() != 0 || b.refused(nat) {
			t.Fatal("a NAT with live registrations was locked out")
		}
		if n := b.log.count("source would be locked out, but is vouched for"); n != 1 {
			t.Errorf("%d vouched lines, want 1", n)
		}
		v := b.journal.of(recordLockoutVouched)
		if len(v) != 1 || detailInt(t, v[0], "Registrations") != 100 {
			t.Errorf("vouched records %+v, want one naming 100 registrations", v)
		}
		if len(b.journal.lockouts()) != 1 {
			t.Errorf("records %+v, want only the vouched one", b.journal.lockouts())
		}
	})
}

// TestScenarioWholeSiteFailure: every daemon at a site has a bad token and
// nothing vouches for it. It is locked out for 1, 2, 4, 8, then 15 minutes
// at a time, each lockout two records however much it refuses, and is back
// within one lockout of the token being fixed.
func TestScenarioWholeSiteFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const site, daemons = "192.0.2.10", 200
		b := newBubbleBroker(t, lockoutLimits(BanEnforce))
		// Every daemon tries once a minute; a refused one tries again next
		// minute.
		for len(b.journal.of(recordLockoutStart)) < 6 {
			for range daemons {
				if !b.refused(site) {
					b.inject(authFail(site))
				}
			}
			time.Sleep(time.Minute)
		}
		var got []time.Duration
		for _, s := range b.journal.of(recordLockoutStart) {
			got = append(got, time.Duration(detailInt(t, s, "Duration"))*time.Minute/60)
		}
		if fmt.Sprint(got) != fmt.Sprint([]time.Duration{1 * time.Minute, 2 * time.Minute, 4 * time.Minute,
			8 * time.Minute, 15 * time.Minute, 15 * time.Minute}) {
			t.Errorf("lockouts %v, want 1, 2, 4, 8, 15, 15 minutes", got)
		}
		if r := b.journal.of(recordLockoutStart)[0].Details["Reasons"].(map[string]any); r["auth_failed"] != 30 {
			t.Errorf("first lockout's reasons %v", r)
		}

		// The token is fixed: the daemons register.
		fixed := time.Now()
		var stops []func()
		for i := range 20 {
			_, stop := b.register(site, fmt.Sprintf("startd-%d", i), time.Minute)
			stops = append(stops, stop)
		}
		defer func() {
			for _, s := range stops {
				s()
			}
		}()
		advanceUntil(t, 17*time.Minute, func() bool { return b.registrations() == 20 })
		if back := time.Since(fixed); back > 16*time.Minute {
			t.Errorf("back %s after the fix, want within one lockout and a reconnect", back)
		}
		lm := b.srv.limits
		lm.sweep(time.Now())
		lm.rep.sweep(time.Now())

		starts, ends := b.journal.of(recordLockoutStart), b.journal.of(recordLockoutEnd)
		if len(starts) != 6 || len(ends) != 6 || len(b.journal.lockouts()) != 12 {
			t.Fatalf("%d starts, %d ends, %d records; want 6, 6 and 12", len(starts), len(ends), len(b.journal.lockouts()))
		}
		// The first 15-minute lockout refused 200 tries a minute for all of
		// it (the second was cut short by the fix).
		if n := detailInt(t, ends[4], "Refused"); n < 2000 {
			t.Errorf("the last lockout refused %d connections, want thousands in its two records", n)
		}
	})
}

// TestScenarioBannerGrabber: a scanner sending HTTP is locked out after four
// tries, and longer each time it comes back, up to a day.
func TestScenarioBannerGrabber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const scanner = "203.0.113.66"
		b := newBubbleBroker(t, lockoutLimits(BanEnforce))
		get := []byte("GET / HTTP/1.1\r\nHost: ccb\r\n\r\n")
		for range 3 {
			b.send(scanner, get)
		}
		if b.refused(scanner) {
			t.Fatal("locked out after three probes")
		}
		b.send(scanner, get)
		if !b.refused(scanner) {
			t.Fatal("not locked out after four probes")
		}
		s := b.journal.of(recordLockoutStart)[0]
		if fp := s.Details["Fingerprints"].(map[string]any); fp["http"] != 4 || s.Reason != "probe" {
			t.Errorf("start record %+v", s)
		}
		// It keeps coming back, four probes each time its lockout lifts; the
		// probes it sends while locked out are refused unread.
		for len(b.journal.of(recordLockoutStart)) < 10 {
			b.send(scanner, get)
			if b.refused(scanner) {
				time.Sleep(time.Minute)
			}
		}
		var got []int64
		for _, s := range b.journal.of(recordLockoutStart) {
			got = append(got, detailInt(t, s, "Duration")/60)
		}
		if fmt.Sprint(got) != "[10 20 40 80 160 320 640 1280 1440 1440]" {
			t.Errorf("lockouts %v minutes, want doubling from 10 to a day", got)
		}
	})
}

// TestScenarioSilentHolders: a peer that opens connections and sends
// nothing until the handshake deadline is locked out after ten at once; nine
// are not enough.
func TestScenarioSilentHolders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const holder, fewer = "203.0.113.77", "203.0.113.78"
		b := newBubbleBroker(t, lockoutLimits(BanEnforce))
		var held []net.Conn
		for range 10 {
			held = append(held, b.dial(holder))
		}
		for range 9 {
			held = append(held, b.dial(fewer))
		}
		time.Sleep(cedarserverHandshakeDeadline)
		synctest.Wait()
		for _, c := range held {
			_ = c.Close()
		}
		if b.refused(fewer) {
			t.Error("locked out after nine silent holds")
		}
		if !b.refused(holder) {
			t.Fatal("not locked out after ten silent holds")
		}
		s := b.journal.of(recordLockoutStart)
		if len(s) != 1 || s[0].Subject != holder || s[0].Details["Reasons"].(map[string]any)[reasonSilent] != 10 {
			t.Errorf("start records %+v", s)
		}
	})
}

// TestScenarioHealthChecks: a load balancer's TCP check, connecting and
// closing every ten seconds for an hour, scores nothing and records
// nothing.
func TestScenarioHealthChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const lb = "10.0.0.5"
		b := newBubbleBroker(t, lockoutLimits(BanEnforce))
		for range 360 {
			b.send(lb, nil)
			time.Sleep(10 * time.Second)
		}
		if b.level(lb, trackProbe) != 0 || b.refused(lb) || len(b.journal.lockouts()) != 0 {
			t.Errorf("health checks scored %v, records %+v", b.reasons(lb, trackProbe), b.journal.lockouts())
		}
	})
}
