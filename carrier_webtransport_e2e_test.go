package ccbserver

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/ccb"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// These run CCB traffic between two brokers over the WebTransport carrier, with
// a UDP relay standing for the network between them. The relay and the
// WebSocket listener share a port, as a broker's two listeners do.

type webTransportRig struct {
	t         *testing.T
	relay     *proxytest.UDPRelay
	outside   *Server
	outRec    *logCatcher
	inside    *Server
	inAddr    string
	inRec     *logCatcher
	targetIP  string
	outsideAt string
}

// startWebTransportRig starts both brokers. block has the relay drop UDP from
// the beginning.
func startWebTransportRig(t *testing.T, block bool, change func(out, in *Config)) *webTransportRig {
	t.Helper()
	r := &webTransportRig{t: t, targetIP: nonLoopbackIPv4(t)}
	wssURL, ln, serverTLS, clientTLS := wssCarrier(t)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r.relay = proxytest.NewUDPRelayAt(t, ln.Addr().String(), udp.LocalAddr().String())
	if block {
		r.relay.Block()
	}
	out := Config{
		Security:                plaintextSec(),
		RequestTimeout:          10 * time.Second,
		OutboundProxy:           true,
		OutboundTargetAllowlist: []string{r.targetIP + "/32"},
		CarrierListen:           wssURL,
		CarrierInner:            ln,
		CarrierTLS:              serverTLS,
		CarrierTokenVerify:      carrierTokenVerifier,
		CarrierWebTransport:     true,
		CarrierWebTransportConn: udp,
	}
	next := webTransportURL(wssURL)
	in := Config{
		Security:       plaintextSec(),
		RequestTimeout: 10 * time.Second,
		Upstream: &UpstreamConfig{
			BrokerAddr:        next,
			Security:          plaintextSec(),
			HeartbeatInterval: 30 * time.Second,
			ReconnectInterval: 200 * time.Millisecond,
		},
		OutboundProxy:           true,
		OutboundNextHop:         next,
		OutboundNextHopSecurity: plaintextSec(),
		CarrierClientTLS:        clientTLS,
		CarrierProxy:            wscarrier.NoProxy,
		CarrierToken:            carrierToken,
		CarrierKeepalive:        time.Second,
	}
	if change != nil {
		change(&out, &in)
	}
	var stop func()
	r.outsideAt, r.outside, r.outRec, stop = startInsideWSSCCBConfig(t, out)
	t.Cleanup(stop)
	r.inAddr, r.inside, r.inRec, stop = startInsideWSSCCBConfig(t, in)
	t.Cleanup(stop)
	t.Cleanup(func() {
		if t.Failed() {
			r.inRec.dump(t, "inside")
			r.outRec.dump(t, "outside")
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := r.inside.WaitTunnelReady(ctx); err != nil {
		t.Fatalf("the inside broker never registered: %v", err)
	}
	return r
}

// echo is an address that answers with what it is sent.
func (r *webTransportRig) echo() string {
	r.t.Helper()
	ln, err := net.Listen("tcp", r.targetIP+":0")
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	return "<" + ln.Addr().String() + ">"
}

// connect opens an outbound connection through both brokers.
func (r *webTransportRig) connect(to string) net.Conn {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := ccb.OutboundConnect(ctx, r.inAddr, to, ccb.OutboundOptions{Security: plaintextSec(), Name: "webtransport-test", Timeout: 25 * time.Second})
	if err != nil {
		r.t.Fatalf("outbound connection: %v", err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	return c
}

func (r *webTransportRig) roundTrip(c net.Conn) {
	r.t.Helper()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(c, "ping"); err != nil {
		r.t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		r.t.Fatalf("read back %q, %v", got, err)
	}
}

// inbound reaches an EP registered with the inside broker, at contact, from
// the pool.
func (r *webTransportRig) inbound(contact string, served <-chan struct{}) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := ccb.Dial(ctx, contactsFor(r.t, contact), ccb.DialOptions{Security: plaintextSec(), TargetDesc: "tunneled-ep", Timeout: 25 * time.Second})
	if err != nil {
		r.t.Fatalf("dialing the tunneled EP %q: %v", contact, err)
	}
	defer func() { _ = conn.Close() }()
	if err := endToEndDCNop(ctx, conn, contact); err != nil {
		r.t.Fatalf("DC_NOP to the tunneled EP: %v", err)
	}
	select {
	case <-served:
	case <-ctx.Done():
		r.t.Fatal("the EP did not get its DC_NOP")
	}
}

// published is the inside broker's one entry in CCBWebTransportCarriers.
func (r *webTransportRig) published() (transport, reason string, falls int64) {
	r.t.Helper()
	ad := classad.New()
	r.inside.PublishStats(ad)
	list, ok := ad.EvaluateAttr("CCBWebTransportCarriers").ListValue()
	if ok != nil || len(list) != 1 {
		r.t.Fatalf("CCBWebTransportCarriers: %v, %v", list, ok)
	}
	e, err := list[0].ClassAdValue()
	if err != nil {
		r.t.Fatal(err)
	}
	transport, _ = e.EvaluateAttrString("Transport")
	reason, _ = e.EvaluateAttrString("FallbackReason")
	falls, _ = e.EvaluateAttrInt("Fallbacks")
	return transport, reason, falls
}

func (r *webTransportRig) sessions() int64 {
	r.t.Helper()
	ad := classad.New()
	r.outside.PublishStats(ad)
	n, ok := ad.EvaluateAttrInt("CCBWebTransportSessions")
	if !ok {
		r.t.Fatal("the outside broker publishes no CCBWebTransportSessions")
	}
	return n
}

// waitFor waits for the inside broker to log msg.
func (r *webTransportRig) waitFor(msg string) {
	r.t.Helper()
	if !r.inRec.sawWithin(msg, time.Minute) {
		r.t.Fatalf("the inside broker never logged %q", msg)
	}
}

const (
	fellBackMsg = "the WebTransport carrier does not get through; carrying the tunnel over the WebSocket instead (CCB_CARRIER_FALLBACK)"
	reachesMsg  = "UDP reaches the broker again; the next connection will use WebTransport"
	returnedMsg = "carrier session established; connections in use stay on the one before it"
)

// TestCCBOverWebTransport passes CCB traffic both ways, with a token on the
// carrier and without one.
func TestCCBOverWebTransport(t *testing.T) {
	for name, noToken := range map[string]bool{"token": false, "no token": true} {
		t.Run(name, func(t *testing.T) {
			r := startWebTransportRig(t, false, func(out, in *Config) {
				out.CarrierUnauthenticated, in.CarrierUnauthenticated = noToken, noToken
			})
			served := make(chan struct{}, 1)
			contact, stop := startRegisteredCedarEP(t, r.inAddr, served)
			defer stop()
			r.inbound(contact, served)
			r.roundTrip(r.connect(r.echo()))
			if tr, reason, falls := r.published(); tr != "webtransport" || reason != "" || falls != 0 {
				t.Errorf("published %s, %q, %d", tr, reason, falls)
			}
			if n := r.sessions(); n != 1 {
				t.Errorf("%d WebTransport sessions at the outside broker", n)
			}
			if !strings.Contains(r.inRec.line("carrier session established"), "over WebTransport") {
				t.Errorf("the log does not say which carrier is in use: %s", r.inRec.line("carrier session established"))
			}
			for _, res := range r.inside.CheckCarriers(t.Context()) {
				if !res.OK() {
					t.Errorf("the carrier check failed:\n%s", res)
				}
			}
		})
	}
}

// TestWebTransportBlocked: with UDP dropped from the start the tunnel runs over
// the WebSocket. Once it passes, new connections use WebTransport, the ones in
// use carry on, and the contact handed out stays good.
func TestWebTransportBlocked(t *testing.T) {
	r := startWebTransportRig(t, true, nil)
	served := make(chan struct{}, 2)
	contact, stop := startRegisteredCedarEP(t, r.inAddr, served)
	defer stop()
	echo := r.echo()
	inUse := r.connect(echo)
	r.roundTrip(inUse)
	tunnel := r.inside.TunnelContact()
	if tr, reason, falls := r.published(); tr != "websocket" || !strings.Contains(reason, "no answer over UDP") || falls != 1 {
		t.Errorf("published %s, %q, %d", tr, reason, falls)
	}
	if n := r.inRec.count(fellBackMsg); n != 1 || r.sessions() != 0 {
		t.Errorf("logged the fallback %d times, with %d WebTransport sessions", n, r.sessions())
	}
	if line := r.inRec.line("carrier session established"); !strings.Contains(line, "over the WebSocket (WebTransport fallback)") {
		t.Errorf("the log does not say which carrier is in use: %s", line)
	}
	checks := r.inside.CheckCarriers(t.Context())
	if len(checks) != 1 || !checks[0].OK() || !strings.Contains(checks[0].String(), "WARN udp-quic") {
		t.Errorf("the carrier check of a tunnel that fell back: %v", checks)
	}
	if res := r.inside.CheckWebTransport(t.Context()); len(res) != 1 || res[0].OK() || !strings.Contains(res[0].String(), "firewall") {
		t.Errorf("the WebTransport check with UDP blocked: %v", res)
	}

	r.relay.Unblock()
	w := r.inside.carrier.wt
	w.mu.Lock()
	w.interval = 10 * time.Millisecond // ask now, not in five minutes
	w.mu.Unlock()
	w.changed <- struct{}{}
	r.waitFor(reachesMsg)
	if r.sessions() != 0 {
		t.Error("a session was opened with no connection to use it")
	}
	r.roundTrip(r.connect(echo))
	r.waitFor(returnedMsg)
	if tr, reason, falls := r.published(); tr != "webtransport" || reason != "" || falls != 1 {
		t.Errorf("published %s, %q, %d", tr, reason, falls)
	}
	if n := r.sessions(); n != 1 {
		t.Errorf("%d WebTransport sessions", n)
	}
	r.roundTrip(inUse)
	if got := r.inside.TunnelContact(); got != tunnel {
		t.Errorf("the tunnel contact changed from %s to %s", tunnel, got)
	}
	r.inbound(contact, served)
	if res := r.inside.CheckWebTransport(t.Context()); len(res) != 1 || !res[0].OK() {
		t.Errorf("the WebTransport check with UDP open: %v", res)
	}
}

// TestWebTransportReset: an end that resets its connection in the middle of a
// transfer is not taken for one that had finished, at the other end of two
// brokers and a WebTransport carrier.
func TestWebTransportReset(t *testing.T) {
	r := startWebTransportRig(t, false, nil)
	ln, err := net.Listen("tcp", r.targetIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	for _, who := range []string{"the target", "the requester"} {
		near := r.connect("<" + ln.Addr().String() + ">")
		far, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		resets, sees := far, near
		if who == "the requester" {
			resets, sees = near, far
		}
		if _, err := io.WriteString(resets, "half an ans"); err != nil {
			t.Fatal(err)
		}
		_ = sees.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadFull(sees, make([]byte, 11)); err != nil {
			t.Fatal(err)
		}
		if err := resets.(*net.TCPConn).SetLinger(0); err != nil {
			t.Fatal(err)
		}
		_ = resets.Close()
		_, err = sees.Read(make([]byte, 1))
		var ne net.Error
		if err == nil || errors.Is(err, io.EOF) || (errors.As(err, &ne) && ne.Timeout()) {
			t.Errorf("%s reset its connection, and the other end read %v", who, err)
		}
	}
}

// TestWebTransportOff: a broker that does not serve it has its clients on the
// WebSocket, and one told not to fall back does not.
func TestWebTransportOff(t *testing.T) {
	r := startWebTransportRig(t, false, func(out, _ *Config) { out.CarrierWebTransport = false })
	r.roundTrip(r.connect(r.echo()))
	if tr, _, _ := r.published(); tr != "websocket" {
		t.Errorf("published %s", tr)
	}
	if r.outside.webTransport.Load() != nil {
		t.Error("WebTransport is served though it is off")
	}

	only := r.inside.cfg
	only.CarrierWebTransportOnly = true
	only.Upstream = nil
	addr, _, _, stop := startInsideWSSCCBConfig(t, only)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := outboundDCNop(ctx, addr, "<"+r.targetIP+":1>"); err == nil || !strings.Contains(err.Error(), "no answer over UDP") {
		t.Errorf("without a fallback: %v", err)
	}
}
