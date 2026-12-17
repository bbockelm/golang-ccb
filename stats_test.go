package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client"
)

// serveStats serves a broker built from cfg on a loopback port, filling in
// the address, a plaintext policy and a short request timeout.
func serveStats(t *testing.T, cfg Config) (*Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	cfg.PublicAddress = addr
	if cfg.Security == nil {
		cfg.Security = plaintextSec()
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 5 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(&logCatcher{})
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, ln) }()
	t.Cleanup(cancel)
	return srv, addr
}

// statsAd is the broker's statistics as its collector ad carries them.
func statsAd(s *Server) *classad.ClassAd {
	ad := classad.New()
	s.PublishStats(ad)
	return ad
}

func adInt(t *testing.T, ad *classad.ClassAd, name string) int64 {
	t.Helper()
	v, ok := ad.EvaluateAttrInt(name)
	if !ok {
		t.Fatalf("ad has no integer %s", name)
	}
	return v
}

// waitStat waits for the broker's attribute name to reach want. Counters
// that a handler bumps after answering the client are not yet there when the
// client returns.
func waitStat(t *testing.T, s *Server, name string, want int64) {
	t.Helper()
	waitFor(t, fmt.Sprintf("%s = %d", name, want), func() bool {
		v, _ := statsAd(s).EvaluateAttrInt(name)
		return v == want
	})
}

// wantStats checks each attribute in want against the broker's ad, both the
// lifetime and the recent value (everything here happens within one
// window).
func wantStats(t *testing.T, s *Server, want map[string]int64) {
	t.Helper()
	for name, v := range want {
		waitStat(t, s, name, v)
		waitStat(t, s, "Recent"+name, v)
	}
}

// rawCommand opens an authenticated (plaintext) command connection to addr.
func rawCommand(t *testing.T, addr string, cmd int) *client.HTCondorClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cs := *plaintextSec()
	cs.Command = cmd
	cl, err := client.ConnectAndAuthenticate(ctx, addr, &cs)
	if err != nil {
		t.Fatalf("connecting for command %d: %v", cmd, err)
	}
	return cl
}

// rawRequest sends a CCB_REQUEST with fields and returns the broker's reply.
func rawRequest(t *testing.T, addr string, fields map[string]any) *classad.ClassAd {
	t.Helper()
	cl := rawCommand(t, addr, ccb.CommandRequest)
	defer func() { _ = cl.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(fields)); err != nil {
		t.Fatal(err)
	}
	reply, err := ccb.ReadControlAd(ctx, cl.GetStream())
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

// TestStatsRecentWindow: a counter's recent value covers the current
// quantum and the window's full quanta before it, as HTCondor's
// stats_entry_recent does, while its total keeps everything.
func TestStatsRecentWindow(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	b := newBrokerStats(3*time.Minute, time.Minute, func() time.Time { return now })
	step := func(d time.Duration) { now = now.Add(d) }
	check := func(when string, wantTotal, wantRecent int64, wantLifetime time.Duration) {
		t.Helper()
		s := b.snapshot()
		if s.total[statRequests] != wantTotal || s.recent[statRequests] != wantRecent || s.lifetime != wantLifetime {
			t.Errorf("%s: total %d recent %d lifetime %v, want %d %d %v", when,
				s.total[statRequests], s.recent[statRequests], s.lifetime, wantTotal, wantRecent, wantLifetime)
		}
	}
	b.add(statRequests, 5)
	check("start", 5, 5, 0)
	step(time.Minute)
	b.add(statRequests, 2)
	check("1m", 7, 7, time.Minute)
	step(2 * time.Minute)
	check("3m: the first quantum has left the window", 7, 2, 3*time.Minute)
	step(time.Minute)
	check("4m: everything has left", 7, 0, 3*time.Minute)
	b.add(statRequests, 1)
	step(time.Hour)
	check("an hour on", 8, 0, 3*time.Minute)
}

// TestStatsGaugePeak: a gauge reports its value and the highest it has been.
func TestStatsGaugePeak(t *testing.T) {
	b := newBrokerStats(0, 0, nil)
	b.gaugeAdd(gaugeStreamingActive, 1)
	b.gaugeAdd(gaugeStreamingActive, 1)
	b.gaugeAdd(gaugeStreamingActive, -1)
	s := b.snapshot()
	if s.gauge[gaugeStreamingActive] != 1 || s.peak[gaugeStreamingActive] != 2 {
		t.Errorf("gauge %d peak %d, want 1 and 2", s.gauge[gaugeStreamingActive], s.peak[gaugeStreamingActive])
	}
}

// TestStatsRegistration: a registration is an endpoint connected and
// registered; a disconnect leaves it registered; reclaiming the ccbid is a
// reconnect.
func TestStatsRegistration(t *testing.T) {
	s, addr := serveStats(t, Config{})
	contact, cookie, ok, drop := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "stats-test"})
	if !ok {
		t.Fatal("registration refused")
	}
	wantStats(t, s, map[string]int64{"CCBReconnects": 0})
	waitStat(t, s, "CCBEndpointsConnected", 1)
	waitStat(t, s, "CCBEndpointsRegistered", 1)

	drop()
	waitStat(t, s, "CCBEndpointsConnected", 0)
	waitStat(t, s, "CCBEndpointsRegistered", 1)
	waitStat(t, s, "CCBEndpointsConnectedPeak", 1)

	again, _, ok, _ := rawRegister(t, addr, nil, map[string]any{
		ccb.AttrName: "stats-test", ccb.AttrCCBID: contact, ccb.AttrClaimID: cookie,
	})
	if !ok || again != contact {
		t.Fatalf("reclaimed contact %q, want %q", again, contact)
	}
	wantStats(t, s, map[string]int64{"CCBReconnects": 1})
	waitStat(t, s, "CCBEndpointsConnected", 1)
	waitStat(t, s, "CCBEndpointsRegistered", 1)
}

// TestStatsRequestNotFound: a request for a ccbid nothing holds is a request
// and a request not found, and neither succeeded nor failed.
func TestStatsRequestNotFound(t *testing.T) {
	s, addr := serveStats(t, Config{})
	reply := rawRequest(t, addr, map[string]any{
		ccb.AttrCCBID: "999", ccb.AttrClaimID: "connect-id", ccb.AttrMyAddress: "<127.0.0.1:1>",
	})
	if ok, _ := ccb.AdBool(reply, ccb.AttrResult); ok {
		t.Fatal("request for an unknown ccbid succeeded")
	}
	wantStats(t, s, map[string]int64{
		"CCBRequests": 1, "CCBRequestsNotFound": 1, "CCBRequestsSucceeded": 0, "CCBRequestsFailed": 0,
	})
}

// TestStatsStandardRequest: a standard request the target completes is a
// request succeeded; one whose target cannot connect back is a request
// failed. Neither is a streaming request.
func TestStatsStandardRequest(t *testing.T) {
	s, addr := serveStats(t, Config{})
	contact, stopTgt := startEchoTarget(t, addr)
	defer stopTgt()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := ccb.Dial(ctx, contactsFor(t, contact), ccb.DialOptions{
		Security: plaintextSec(), ListenAddr: "127.0.0.1:0", TargetDesc: "echo-target", Timeout: 6 * time.Second,
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	assertEcho(t, conn)
	_ = conn.Close()
	wantStats(t, s, map[string]int64{"CCBRequests": 1, "CCBRequestsSucceeded": 1, "CCBRequestsFailed": 0})

	// Nothing listens on port 1, so the target's connect back fails and it
	// says so.
	_, id, _ := strings.Cut(contact, "#")
	reply := rawRequest(t, addr, map[string]any{
		ccb.AttrCCBID: id, ccb.AttrClaimID: "connect-id", ccb.AttrMyAddress: "<127.0.0.1:1>",
	})
	if ok, _ := ccb.AdBool(reply, ccb.AttrResult); ok {
		t.Fatal("a request whose target could not connect back succeeded")
	}
	wantStats(t, s, map[string]int64{
		"CCBRequests": 2, "CCBRequestsSucceeded": 1, "CCBRequestsFailed": 1, "CCBStreamingRequests": 0,
	})
}

// TestStatsStreamingRequest: a proxied request is a streaming request and,
// once spliced, a request succeeded and a streaming session, active while it
// relays; its bytes are counted in both directions.
func TestStatsStreamingRequest(t *testing.T) {
	s, addr := serveStats(t, Config{})
	contact, stopTgt := startEchoTarget(t, addr)
	defer stopTgt()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := ccb.Dial(ctx, contactsFor(t, contact), ccb.DialOptions{
		Security:         plaintextSec(),
		ProxyReturnAddr:  "<10.9.8.7:0?ccbid=" + contact + ">",
		RequireStreaming: true,
		TargetDesc:       "echo-target",
		Timeout:          6 * time.Second,
	})
	if err != nil {
		t.Fatalf("proxy Dial: %v", err)
	}
	assertEcho(t, conn)
	wantStats(t, s, map[string]int64{
		"CCBStreamingRequests": 1, "CCBRequestsSucceeded": 1, "CCBStreamingSessions": 1,
		"CCBRequests": 0, "CCBOutboundSessions": 0,
	})
	waitStat(t, s, "CCBStreamingActive", 1)
	waitStat(t, s, "CCBStreamingHandshakesActive", 0)
	waitStat(t, s, "CCBStreamingHandshakesActivePeak", 1)

	_ = conn.Close()
	waitStat(t, s, "CCBStreamingActive", 0)
	waitStat(t, s, "CCBStreamingActivePeak", 1)
	// "ping" each way.
	wantStats(t, s, map[string]int64{"CCBStreamingBytes": 8, "CCBStreamingFailed": 0})
}

// failingWriter is a connection every write to fails.
type failingWriter struct{ net.Conn }

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write refused") }

// TestStatsStreamingRelayFailed: a relay that ends on a copy error rather
// than a clean close is a streaming session failed.
func TestStatsStreamingRelayFailed(t *testing.T) {
	s := &Server{stats: newBrokerStats(0, 0, nil)}
	reqSide, reqPeer := net.Pipe()
	tgtSide, tgtPeer := net.Pipe()
	done := make(chan spliceStats)
	go func() {
		done <- s.splice(context.Background(), TracedRelay{Op: OpRequest}, endpoint{}, endpoint{}, failingWriter{reqSide}, tgtSide)
	}()
	// The target's byte cannot be written to the requester; the requester
	// then finishes, which ends the other direction.
	if _, err := tgtPeer.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = reqPeer.Close()
	if st := <-done; st.OK() {
		t.Fatalf("relay with a failed write ended OK: %+v", st)
	}
	snap := s.stats.snapshot()
	if snap.total[statStreamingFailed] != 1 || snap.total[statStreamingSessions] != 1 || snap.gauge[gaugeStreamingActive] != 0 {
		t.Errorf("failed %d sessions %d active %d, want 1 1 0",
			snap.total[statStreamingFailed], snap.total[statStreamingSessions], snap.gauge[gaugeStreamingActive])
	}
}

// TestStatsBytesCountedWhileRelaying: a relay counts its bytes while it
// runs, whether it copies through userspace (a carrier's streams, which
// have no ReadFrom, on either side) or the kernel moves them (TCP to TCP).
func TestStatsBytesCountedWhileRelaying(t *testing.T) {
	const n = 3 * spliceChunk
	for _, tc := range []struct {
		name     string
		req, tgt func(*testing.T) (net.Conn, net.Conn) // relay side, peer
	}{
		{"pipe to pipe", pipePair, pipePair},
		{"pipe to TCP", tcpPair, pipePair},
		{"TCP to pipe", pipePair, tcpPair},
		{"TCP to TCP", tcpPair, tcpPair},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newBrokerStats(0, 0, nil)
			st.bytesEvery = 10 * time.Millisecond
			reqSide, reqPeer := tc.req(t)
			tgtSide, tgtPeer := tc.tgt(t)
			done := make(chan spliceStats, 1)
			go func() { done <- spliceConnsCounting(reqSide, tgtSide, st, new(relayBytes)) }()
			go func() { _, _ = tgtPeer.Write(make([]byte, n)) }()
			if _, err := io.ReadFull(reqPeer, make([]byte, n)); err != nil {
				t.Fatal(err)
			}
			waitFor(t, fmt.Sprintf("CCBStreamingBytes = %d with the relay open", n), func() bool {
				return st.snapshot().total[statStreamingBytes] == n
			})
			_ = tgtPeer.Close()
			_ = reqPeer.Close()
			<-done
			if got := st.snapshot().total[statStreamingBytes]; got != n {
				t.Errorf("CCBStreamingBytes = %d after the relay, want %d", got, n)
			}
		})
	}
}

func pipePair(*testing.T) (net.Conn, net.Conn) { return net.Pipe() }

// TestStatsBytesCountedByRelayEnd: a relay's bytes are in CCBStreamingBytes
// by the time it returns, without waiting for the next periodic count.
func TestStatsBytesCountedByRelayEnd(t *testing.T) {
	st := newBrokerStats(0, 0, nil) // counts every 10 s: longer than this test
	for i := range 50 {
		reqSide, reqPeer := net.Pipe()
		tgtSide, tgtPeer := net.Pipe()
		done := make(chan spliceStats, 1)
		go func() { done <- spliceConnsCounting(reqSide, tgtSide, st, new(relayBytes)) }()
		go func() {
			_, _ = tgtPeer.Write([]byte("hello"))
			_ = tgtPeer.Close()
		}()
		if _, err := io.ReadFull(reqPeer, make([]byte, 5)); err != nil {
			t.Fatal(err)
		}
		_ = reqPeer.Close()
		<-done
		if got, want := st.snapshot().total[statStreamingBytes], int64(5*(i+1)); got != want {
			t.Fatalf("relay %d: CCBStreamingBytes = %d when it returned, want %d", i, got, want)
		}
	}
}

// TestStatsCarriers: each carrier pipe is counted while it is up.
func TestStatsCarriers(t *testing.T) {
	s, _ := serveStats(t, Config{})
	h := s.CarrierHooks()
	h.Open(1)
	h.Open(2)
	waitStat(t, s, "CCBCarriersConnected", 2)
	h.Close(1)
	h.Close(1) // already gone
	waitStat(t, s, "CCBCarriersConnected", 1)
	waitStat(t, s, "CCBCarriersConnectedPeak", 2)
	h.Close(2)
	waitStat(t, s, "CCBCarriersConnected", 0)
}

// TestStatsOutbound: a proxy-connect the exit relays is an outbound request,
// an outbound session and a request succeeded; one to a target the allow-list
// refuses is an outbound request alone; one to a target that cannot be
// reached is an outbound failure and a request failed; an inside broker's is
// forwarded.
func TestStatsOutbound(t *testing.T) {
	targetIP := nonLoopbackIPv4(t)
	served := make(chan struct{}, 1)
	tgt, stopTgt := startCedarDialTarget(t, targetIP, served)
	defer stopTgt()

	exit, exitAddr := serveStats(t, Config{OutboundProxy: true, OutboundTargetAllowlist: []string{targetIP}})
	inside, insideAddr := serveStats(t, Config{
		OutboundProxy: true, OutboundNextHop: exitAddr, OutboundNextHopSecurity: plaintextSec(),
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := outboundDCNop(ctx, insideAddr, "<"+tgt+">"); err != nil {
		t.Fatalf("outbound DC_NOP through two brokers: %v", err)
	}
	wantStats(t, inside, map[string]int64{
		"CCBOutboundRequests": 1, "CCBOutboundForwarded": 1, "CCBOutboundSessions": 1,
		"CCBRequestsSucceeded": 1, "CCBOutboundFailed": 0, "CCBStreamingSessions": 1,
	})
	wantStats(t, exit, map[string]int64{
		"CCBOutboundRequests": 1, "CCBOutboundForwarded": 0, "CCBOutboundSessions": 1, "CCBRequestsSucceeded": 1,
	})
	waitStat(t, exit, "CCBOutboundActive", 1)
	for _, b := range []*Server{inside, exit} {
		waitStat(t, b, "CCBStreamingHandshakesActive", 0)
		waitStat(t, b, "CCBStreamingHandshakesActivePeak", 1)
	}
	// The target holds its end open; closing it ends both relays.
	stopTgt()
	waitStat(t, exit, "CCBOutboundActive", 0)
	waitStat(t, exit, "CCBOutboundActivePeak", 1)
	waitStat(t, inside, "CCBOutboundActive", 0)

	if err := outboundDCNop(ctx, exitAddr, "<192.0.2.1:9618>"); err == nil {
		t.Fatal("a target the allow-list refuses was reached")
	}
	// As HTCondor's CCB counts it: an outbound request, and nothing else.
	wantStats(t, exit, map[string]int64{
		"CCBOutboundRequests": 2, "CCBOutboundFailed": 0, "CCBRequestsFailed": 0, "CCBOutboundSessions": 1,
	})

	// A closed port on a permitted host.
	closed, err := net.Listen("tcp", net.JoinHostPort(targetIP, "0"))
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()
	if err := outboundDCNop(ctx, exitAddr, "<"+closedAddr+">"); err == nil {
		t.Fatal("a closed port was reached")
	}
	wantStats(t, exit, map[string]int64{
		"CCBOutboundRequests": 3, "CCBOutboundFailed": 1, "CCBRequestsFailed": 1, "CCBOutboundSessions": 1,
	})
}

// TestStatsTunnelRelayFailed: an inbound relay hop whose route names nothing
// registered here is a failed tunnel relay.
func TestStatsTunnelRelayFailed(t *testing.T) {
	s, _ := serveStats(t, Config{})
	for _, route := range []string{"", "999"} {
		up, peer := net.Pipe()
		s.startInboundRelay(context.Background(), up, ccb.InboundMeta{Route: route})
		_ = peer.Close()
	}
	wantStats(t, s, map[string]int64{"CCBTunnelRelaysFailed": 2, "CCBTunnelRelays": 0, "CCBStreamingRequests": 0})
}

// TestStatsRequestAccounting is requestEnded's table: what each kind of
// request counts, by how far it got and how it ended.
func TestStatsRequestAccounting(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   string
		r    RequestResult
		want []statID
	}{
		{"denied request", OpRequest, RequestResult{Outcome: TraceDenied}, nil},
		{"limited request", OpRequest, RequestResult{Outcome: TraceLimited}, nil},
		{"malformed request", OpRequest, RequestResult{Outcome: TraceBadRequest}, nil},
		{"not found", OpRequest, RequestResult{Outcome: TraceNoTarget}, []statID{statRequests, statRequestsNotFound}},
		{"standard ok", OpRequest, RequestResult{Outcome: TraceOK, Mode: ModeStandard}, []statID{statRequests, statRequestsSucceeded}},
		{"standard timeout", OpRequest, RequestResult{Outcome: TraceTimeout, Mode: ModeStandard}, []statID{statRequests, statRequestsFailed}},
		{"standard per-target limit", OpRequest, RequestResult{Outcome: TraceLimited, Mode: ModeStandard}, []statID{statRequests, statRequestsFailed}},
		{"proxy ok", OpRequest, RequestResult{Outcome: TraceOK, Mode: ModeProxy}, []statID{statStreamingRequests, statRequestsSucceeded}},
		{"proxy forward failed", OpRequest, RequestResult{Outcome: TraceForwardFailed, Mode: ModeProxy}, []statID{statStreamingRequests, statRequestsFailed}},
		{"relay bad route", OpInboundRelay, RequestResult{Outcome: TraceBadRequest}, []statID{statTunnelRelaysFailed}},
		{"relay no target", OpInboundRelay, RequestResult{Outcome: TraceNoTarget}, []statID{statTunnelRelaysFailed}},
		{"relay ok", OpInboundRelay, RequestResult{Outcome: TraceOK, Mode: ModeProxy}, []statID{statTunnelRelays, statStreamingRequests, statRequestsSucceeded}},
		{"relay timeout", OpInboundRelay, RequestResult{Outcome: TraceTimeout, Mode: ModeProxy}, []statID{statTunnelRelays, statStreamingRequests, statRequestsFailed}},
		{"proxy-connect denied", OpProxyConnect, RequestResult{Outcome: TraceDenied}, nil},
		{"proxy-connect limited", OpProxyConnect, RequestResult{Outcome: TraceLimited}, []statID{statOutboundRequests}},
		{"proxy-connect direct ok", OpProxyConnect, RequestResult{Outcome: TraceOK, Transport: TransportDirect}, []statID{statOutboundRequests, statRequestsSucceeded}},
		{"proxy-connect forwarded ok", OpProxyConnect, RequestResult{Outcome: TraceOK, Transport: TransportNextHop}, []statID{statOutboundRequests, statOutboundForwarded, statRequestsSucceeded}},
		{"proxy-connect target refused", OpProxyConnect, RequestResult{Outcome: TraceUnreachable, Transport: TransportDirect, targetRefused: true}, []statID{statOutboundRequests}},
		{"proxy-connect unreachable", OpProxyConnect, RequestResult{Outcome: TraceUnreachable, Transport: TransportNextHop}, []statID{statOutboundRequests, statOutboundForwarded, statOutboundFailed, statRequestsFailed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBrokerStats(0, 0, nil)
			b.requestEnded(tc.op, &tc.r)
			var want [numStats]int64
			for _, id := range tc.want {
				want[id]++
			}
			if got := b.snapshot().total; got != want {
				for id := range numStats {
					if got[id] != want[id] {
						t.Errorf("%s = %d, want %d", statNames[id], got[id], want[id])
					}
				}
			}
		})
	}
}

// TestStatsLimitRefusals: a rate-limit refusal is counted; a refusal of a
// locked-out source is counted as a lockout refusal instead.
func TestStatsLimitRefusals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.Default.Connect = Rate{PerSecond: 0.001, Burst: 1}
		lm, _, _ := newRepLimiter(t, l)
		st := newBrokerStats(0, 0, nil)
		lm.setStats(st)
		refused := 0
		for range 5 {
			if !admitted(lm, "203.0.113.1") {
				refused++
			}
		}
		snap := st.snapshot()
		if refused != 4 || snap.total[statLimitRefusals] != 4 || snap.total[statLockoutRefusals] != 0 {
			t.Errorf("refused %d, CCBLimitRefusals %d, CCBLockoutRefusals %d; want 4, 4, 0",
				refused, snap.total[statLimitRefusals], snap.total[statLockoutRefusals])
		}
	})
}

// TestStatsLockouts: enforce mode counts lockouts and the connections they
// refuse; observe mode counts the same under the Observed names, refusing
// nothing. Either way the lockout is active until it ends.
func TestStatsLockouts(t *testing.T) {
	for _, tc := range []struct {
		mode                 BanMode
		lockout, refusal     statID
		notLockout, notRefus statID
	}{
		{BanEnforce, statLockouts, statLockoutRefusals, statLockoutsObserved, statLockoutRefusalsObserved},
		{BanObserve, statLockoutsObserved, statLockoutRefusalsObserved, statLockouts, statLockoutRefusals},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lm, _, _ := newRepLimiter(t, lockoutLimits(tc.mode))
				st := newBrokerStats(0, 0, nil)
				lm.setStats(st)
				feed(lm, authFail("203.0.113.1"), 30)
				for range 3 {
					if admitted(lm, "203.0.113.1") != (tc.mode == BanObserve) {
						t.Fatalf("%s mode: admission of a locked-out source is wrong", tc.mode)
					}
				}
				snap := st.snapshot()
				if snap.total[tc.lockout] != 1 || snap.total[tc.refusal] != 3 ||
					snap.total[tc.notLockout] != 0 || snap.total[tc.notRefus] != 0 {
					t.Errorf("%s=%d %s=%d %s=%d %s=%d; want 1 3 0 0",
						statNames[tc.lockout], snap.total[tc.lockout], statNames[tc.refusal], snap.total[tc.refusal],
						statNames[tc.notLockout], snap.total[tc.notLockout], statNames[tc.notRefus], snap.total[tc.notRefus])
				}
				if snap.total[statLimitRefusals] != 0 {
					t.Errorf("a lockout refusal counted as a rate-limit refusal")
				}
				enforced, observed := lm.rep.activeLockouts(time.Now())
				if (tc.mode == BanEnforce) != (enforced == 1 && observed == 0) ||
					(tc.mode == BanObserve) != (enforced == 0 && observed == 1) {
					t.Errorf("active lockouts: %d enforced, %d observed", enforced, observed)
				}
				time.Sleep(24 * time.Hour)
				if e, o := lm.rep.activeLockouts(time.Now()); e+o != 0 {
					t.Errorf("a lockout is still active a day later: %d enforced, %d observed", e, o)
				}
			})
		})
	}
}

// TestStatsUpstreamStates: an upstream starts connecting, is connected from
// the moment its registration is seen, disconnected when it is lost, and a
// registration seen again is a reconnect.
func TestStatsUpstreamStates(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	b := newBrokerStats(0, 0, func() time.Time { return now })
	i := b.addUpstream("wss://ccb.example.org/ccb/tunnel")
	up := func() upstreamStat { return b.snapshot().ups[i] }

	b.observeUpstream(i, "")
	if u := up(); u.state != UpstreamConnecting || u.reconnects != 0 {
		t.Fatalf("before registering: %+v", u)
	}
	now = now.Add(time.Minute)
	b.observeUpstream(i, "<ccb.example.org:443>#7")
	b.observeUpstream(i, "<ccb.example.org:443>#7")
	if u := up(); u.state != UpstreamConnected || !u.since.Equal(now) || u.reconnects != 0 || u.contact == "" {
		t.Fatalf("registered: %+v", u)
	}
	since := now
	now = now.Add(time.Minute)
	b.observeUpstream(i, "<ccb.example.org:443>#7")
	if u := up(); !u.since.Equal(since) {
		t.Errorf("a registration still in place moved ConnectedSince to %v", u.since)
	}
	b.observeUpstream(i, "")
	if u := up(); u.state != UpstreamDisconnected || u.contact != "" {
		t.Fatalf("lost: %+v", u)
	}
	now = now.Add(time.Minute)
	b.observeUpstream(i, "<ccb.example.org:443>#7")
	if u := up(); u.state != UpstreamConnected || u.reconnects != 1 || !u.since.Equal(now) {
		t.Fatalf("re-registered: %+v", u)
	}
	if got := b.snapshot().total[statUpstreamReconnects]; got != 1 {
		t.Errorf("CCBUpstreamReconnects = %d, want 1", got)
	}

	// Lost and made again between two looks, under a new ccbid.
	now = now.Add(time.Minute)
	b.observeUpstream(i, "<ccb.example.org:443>#8")
	if u := up(); u.state != UpstreamConnected || u.reconnects != 2 || !u.since.Equal(now) || u.contact != "<ccb.example.org:443>#8" {
		t.Fatalf("registered under a new contact: %+v", u)
	}
	if got := b.snapshot().total[statUpstreamReconnects]; got != 2 {
		t.Errorf("CCBUpstreamReconnects = %d, want 2", got)
	}
}

// TestStatsInsideBrokerAd: an inside broker's ad reports its upstream
// connected, with when and under which contact, and its next hop.
func TestStatsInsideBrokerAd(t *testing.T) {
	_, outside := serveStats(t, Config{})
	inside, _ := serveStats(t, Config{
		Upstream:                &UpstreamConfig{BrokerAddr: outside, Security: plaintextSec(), HeartbeatInterval: 30 * time.Second},
		OutboundProxy:           true,
		OutboundNextHop:         outside,
		OutboundNextHopSecurity: plaintextSec(),
	})
	waitStat(t, inside, "CCBUpstreamsConnected", 1)
	ad := statsAd(inside)
	if n := adInt(t, ad, "CCBUpstreamsConfigured"); n != 1 {
		t.Errorf("CCBUpstreamsConfigured = %d", n)
	}
	if n := adInt(t, ad, "CCBUpstreamReconnects") + adInt(t, ad, "RecentCCBUpstreamReconnects"); n != 0 {
		t.Errorf("CCBUpstreamReconnects and its recent value sum to %d, want 0", n)
	}
	if hop, _ := ad.EvaluateAttrString("CCBOutboundNextHop"); hop != outside {
		t.Errorf("CCBOutboundNextHop = %q, want %q", hop, outside)
	}
	v := ad.EvaluateAttr("CCBUpstreams")
	list, err := v.ListValue()
	if err != nil || len(list) != 1 {
		t.Fatalf("CCBUpstreams = %v", v)
	}
	u, err := list[0].ClassAdValue()
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := u.EvaluateAttrString("State"); s != UpstreamConnected {
		t.Errorf("upstream State = %q", s)
	}
	if a, _ := u.EvaluateAttrString("Address"); a != outside {
		t.Errorf("upstream Address = %q", a)
	}
	if c, _ := u.EvaluateAttrString("Contact"); c != inside.TunnelContact() {
		t.Errorf("upstream Contact = %q, want %q", c, inside.TunnelContact())
	}
	if since, ok := u.EvaluateAttrInt("ConnectedSince"); !ok || time.Since(time.Unix(since, 0)) > time.Minute {
		t.Errorf("upstream ConnectedSince = %d", since)
	}
}

// TestStatsAdAttributes: the ad carries every counter with its recent value,
// every gauge with its peak, the lockout figures, and no upstream for a
// broker that has none.
func TestStatsAdAttributes(t *testing.T) {
	s, _ := serveStats(t, Config{})
	s.JobNetwork() // without it, or VPNExit, the CCBVPN attributes are left out
	ad := statsAd(s)
	var want []string
	for id, n := range statNames {
		if statID(id) != statUpstreamReconnects {
			want = append(want, n, "Recent"+n)
		}
	}
	for _, n := range gaugeNames {
		want = append(want, n, n+"Peak")
	}
	want = append(want, "RecentStatsLifetime", "CCBLockoutsActive", "CCBLockoutsActiveObserved")
	for _, n := range want {
		adInt(t, ad, n)
	}
	// The HTCondor CCB server's names, which existing queries use.
	for _, n := range []string{
		"CCBEndpointsConnected", "CCBEndpointsRegistered", "CCBReconnects", "CCBRequests",
		"CCBRequestsNotFound", "CCBRequestsSucceeded", "CCBRequestsFailed",
		"RecentCCBReconnects", "RecentCCBRequests", "CCBEndpointsConnectedPeak",
	} {
		adInt(t, ad, n)
	}
	if m, _ := ad.EvaluateAttrString("CCBLockoutMode"); m != string(BanOff) {
		t.Errorf("CCBLockoutMode = %q", m)
	}
	for _, n := range []string{"CCBUpstreams", "CCBUpstreamsConfigured", "CCBUpstreamReconnects", "CCBOutboundNextHop"} {
		if _, ok := ad.Lookup(n); ok {
			t.Errorf("a broker with no upstream publishes %s", n)
		}
	}
}

// TestStatsPublishNoSecrets: a next hop or upstream written with a
// credential in it is published without one.
func TestStatsPublishNoSecrets(t *testing.T) {
	const secret = "s3cr3t"
	for _, tc := range []struct{ in, want string }{
		{"<ccb.example.org:9618>", "<ccb.example.org:9618>"},
		{"ccb.example.org:9618", "ccb.example.org:9618"},
		{"[2001:db8::1]:9618", "[2001:db8::1]:9618"},
		{"<10.0.0.1:9618?sock=collector&alias=ccb.example.org>", "<10.0.0.1:9618?sock=collector&alias=ccb.example.org>"},
		{"wss://ccb.example.org/ccb/tunnel", "wss://ccb.example.org"},
		{"wss://user:" + secret + "@ccb.example.org:443/ccb/tunnel?token=" + secret + "#" + secret, "wss://ccb.example.org:443"},
		{"wss://ccb.example.org/t/" + secret, "wss://ccb.example.org"},
		{"ws://" + secret + "@ccb.example.org/t", "ws://ccb.example.org"},
		{"tcp://user:" + secret + "@127.0.0.1:9700", "tcp://127.0.0.1:9700"},
		{"ssh://ccb:" + secret + "@login.cluster.edu", "ssh://login.cluster.edu"},
		{"ssh://ccb@login.cluster.edu:2222", "ssh://login.cluster.edu:2222"},
		{"wss://[2001:db8::1]:443/t", "wss://[2001:db8::1]:443"},
		// Not cleanly a URL: the scheme alone.
		{"wss://user:" + secret + "@[::1", "wss://"},
		{"wss://user:9618/" + secret + "@ccb.example.org", "wss://"},
		{"wss://user:1234?" + secret + "@ccb.example.org", "wss://"},
		{"wss://user:" + secret + "/x@ccb.example.org", "wss://"},
		{"wss://", "wss://"},
		{"cmd:/usr/bin/ssh -o IdentityFile=/k --token " + secret + " bastion", "cmd:ssh"},
		{"cmd:env TOKEN=" + secret + " ssh bastion", "cmd:env"},
		{"cmd:TOKEN=" + secret + " ssh bastion", "cmd:ssh"},
		{"cmd:TOKEN=" + secret + " A_1=" + secret + " /opt/bin/ssh-tunnel", "cmd:ssh-tunnel"},
		{"cmd:TOKEN=" + secret, "cmd:"},
		{"cmd:", "cmd:"},
		{"fs:/gpfs/pool/ccb-tunnel", "fs:/gpfs/pool/ccb-tunnel"},
		{"stdio:", "stdio:"},
		// Neither a Sinful nor a host:port.
		{"user:" + secret + "@ccb.example.org:9618", ""},
		{"<user:" + secret + "@ccb.example.org:9618>", ""},
		{secret, ""},
	} {
		if got := PublishableAddress(tc.in); got != tc.want {
			t.Errorf("PublishableAddress(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// And in the ad itself.
	hop := "wss://ccb:" + secret + "@127.0.0.1:1/ccb/tunnel?token=" + secret
	s := &Server{
		cfg:    Config{OutboundNextHop: hop},
		stats:  newBrokerStats(0, 0, nil),
		limits: &limiter{rep: newReputation(&policy{}, nil, nil)},
	}
	s.stats.addUpstream(hop)
	s.stats.observeUpstream(0, "<127.0.0.1:1>#3")
	ad := statsAd(s)
	if text := ad.String(); strings.Contains(text, secret) {
		t.Errorf("the ad publishes the secret: %s", text)
	}
	if got, _ := ad.EvaluateAttrString("CCBOutboundNextHop"); got != "wss://127.0.0.1:1" {
		t.Errorf("CCBOutboundNextHop = %q", got)
	}

	// htc-ccb sets the list form, OutboundNextHops; each hop is published,
	// with its credentials removed.
	s.cfg = Config{OutboundNextHops: []string{hop, "ccb.example.org:9618"}}
	ad = statsAd(s)
	if text := ad.String(); strings.Contains(text, secret) {
		t.Errorf("the ad publishes the secret: %s", text)
	}
	if got, _ := ad.EvaluateAttrString("CCBOutboundNextHop"); got != "wss://127.0.0.1:1, ccb.example.org:9618" {
		t.Errorf("CCBOutboundNextHop from OutboundNextHops = %q", got)
	}
}
