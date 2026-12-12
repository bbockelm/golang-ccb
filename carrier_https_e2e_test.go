package ccbserver

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// These run real CCB traffic -- an EP registering through the inside broker,
// a pool client's request reaching it through the outside broker, and an
// outbound proxy-connect splice -- over the HTTPS carrier, through each kind of
// proxy it exists to get past: one that buffers responses, one that resets
// connections, one that intercepts TLS and refuses Upgrade, and a plain-HTTP
// forward proxy with no CONNECT.

// testPollHold keeps held polls short, so a buffering proxy (which holds each
// response for the whole hold) costs seconds rather than the default 25.
const testPollHold = 2 * time.Second

type httpsCarrierEnv struct {
	listenURL string // what the outside broker serves (ws:// or wss://)
	nextHop   string // what the inside broker dials
	serverTLS *tls.Config
	clientTLS *tls.Config
	proxyFn   func(*http.Request) (*url.URL, error)
	unauth    bool
	fallback  bool
}

// startOutsideHTTPCarrierCCB starts an outside broker serving env's carrier, and
// the exit for outbound proxy-connects to allowlist.
func startOutsideHTTPCarrierCCB(t *testing.T, env httpsCarrierEnv, ln net.Listener, allowlist []string) (tcpAddr string, rec *logCatcher, stop func()) {
	t.Helper()
	cl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpAddr = cl.Addr().String()
	rec = &logCatcher{}
	cfg := Config{
		PublicAddress:           tcpAddr,
		Security:                plaintextSec(),
		RequestTimeout:          10 * time.Second,
		OutboundProxy:           len(allowlist) > 0,
		OutboundTargetAllowlist: allowlist,
		CarrierListen:           env.listenURL,
		CarrierInner:            ln,
		CarrierTLS:              env.serverTLS,
		Logger:                  slog.New(rec),
	}
	if env.unauth {
		cfg.CarrierUnauthenticated = true
	} else {
		cfg.CarrierTokenVerify = carrierTokenVerifier
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, cl) }()
	return tcpAddr, rec, cancel
}

func insideCarrierConfig(env httpsCarrierEnv) Config {
	cfg := Config{
		Security:       plaintextSec(),
		RequestTimeout: 10 * time.Second,
		Upstream: &UpstreamConfig{
			BrokerAddr:        env.nextHop,
			Security:          plaintextSec(),
			HeartbeatInterval: 30 * time.Second,
		},
		OutboundProxy:           true,
		OutboundNextHop:         env.nextHop,
		OutboundNextHopSecurity: plaintextSec(),
		CarrierClientTLS:        env.clientTLS,
		CarrierProxy:            env.proxyFn,
		CarrierPollHold:         testPollHold,
		CarrierFallback:         env.fallback,
	}
	if env.unauth {
		cfg.CarrierUnauthenticated = true
	} else {
		cfg.CarrierToken = carrierToken
	}
	return cfg
}

// interceptedEnv is an https:// carrier behind a TLS-intercepting proxy with
// opts: the node trusts only the site CA the proxy presents, and the proxy
// trusts the broker.
func interceptedEnv(t *testing.T, opts proxytest.HTTPOptions) (httpsCarrierEnv, net.Listener, *proxytest.HTTPProxy) {
	t.Helper()
	brokerServer, brokerClient := proxytest.SelfSignedTLS(t)
	siteServer, siteClient := proxytest.SelfSignedTLS(t)
	opts.InterceptTLS, opts.UpstreamTLS = siteServer, brokerClient
	proxy := proxytest.StartHTTP(t, opts)
	wssURL, ln := heldCarrier(t, "wss")
	return httpsCarrierEnv{
		listenURL: wssURL,
		nextHop:   pollURL(wssURL),
		serverTLS: brokerServer,
		clientTLS: siteClient,
		proxyFn:   proxy.ProxyFunc(),
	}, ln, proxy
}

// runCCBTrafficOverCarrier brings up both brokers over env and passes the three
// kinds of CCB traffic through them.
func runCCBTrafficOverCarrier(t *testing.T, env httpsCarrierEnv, ln net.Listener) {
	t.Helper()
	targetIP := nonLoopbackIPv4(t)
	targetServed := make(chan struct{}, 1)
	targetAddr, stopTgt := startLingeringDialTarget(t, targetIP, targetServed)
	defer stopTgt()

	outsideAddr, outsideRec, stopOut := startOutsideHTTPCarrierCCB(t, env, ln, []string{targetIP + "/32"})
	defer stopOut()
	insideAddr, insideSrv, insideRec, stopIn := startInsideWSSCCBConfig(t, insideCarrierConfig(env))
	defer stopIn()

	rctx, rcancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer rcancel()
	if err := insideSrv.WaitTunnelReady(rctx); err != nil {
		insideRec.dump(t, "inside")
		t.Fatalf("the inside broker never registered upstream over the carrier: %v", err)
	}
	if tc := insideSrv.TunnelContact(); !strings.HasPrefix(tc, outsideAddr+"#") {
		t.Fatalf("tunnel contact %q does not carry the outside broker's address %q", tc, outsideAddr)
	}

	// Inbound: an EP registers, and a pool client reaches it.
	epServed := make(chan struct{}, 1)
	epContact, stopEP := startRegisteredCedarEP(t, insideAddr, epServed)
	defer stopEP()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := ccb.Dial(ctx, contactsFor(t, epContact), ccb.DialOptions{
		Security:   plaintextSec(),
		TargetDesc: "tunneled-ep-https",
		Timeout:    25 * time.Second,
	})
	if err != nil {
		insideRec.dump(t, "inside")
		outsideRec.dump(t, "outside")
		t.Fatalf("dialing the tunneled EP %q: %v", epContact, err)
	}
	defer func() { _ = conn.Close() }()
	if err := endToEndDCNop(ctx, conn, epContact); err != nil {
		t.Fatalf("end-to-end DC_NOP to the tunneled EP: %v", err)
	}
	select {
	case <-epServed:
	case <-time.After(15 * time.Second):
		t.Fatal("the EP's DC_NOP did not dispatch through the inbound tunnel")
	}

	// Outbound: a proxy-connect splice out through the outside broker.
	if err := outboundDCNop(ctx, insideAddr, "<"+targetAddr+">"); err != nil {
		t.Fatalf("outbound DC_NOP over the carrier: %v", err)
	}
	select {
	case <-targetServed:
	case <-time.After(15 * time.Second):
		t.Fatal("the target's DC_NOP did not run; the outbound command did not cross the carrier")
	}
	if !insideRec.saw("proxy-connect splice established") || !outsideRec.saw("proxy-connect splice established") {
		t.Error("a broker did not log the outbound splice")
	}
}

func TestCCBOverHTTPSCarrierThroughBufferingProxy(t *testing.T) {
	env, ln, proxy := interceptedEnv(t, proxytest.HTTPOptions{Buffer: true})
	runCCBTrafficOverCarrier(t, env, ln)
	if _, fwd, _, _ := proxy.Stats(); fwd == 0 {
		t.Fatal("no request crossed the buffering proxy")
	}
}

func TestCCBOverHTTPSCarrierThroughResettingProxy(t *testing.T) {
	env, ln, proxy := interceptedEnv(t, proxytest.HTTPOptions{ResetEvery: 5})
	runCCBTrafficOverCarrier(t, env, ln)
	if _, _, resets, _ := proxy.Stats(); resets == 0 {
		t.Fatal("the proxy reset no connection, so nothing was retransmitted")
	}
}

// The case the carrier exists for: a TLS-intercepting proxy that will not pass
// a WebSocket upgrade. The https:// carrier crosses it.
func TestCCBOverHTTPSCarrierThroughUpgradeRefusingProxy(t *testing.T) {
	env, ln, proxy := interceptedEnv(t, proxytest.HTTPOptions{})
	runCCBTrafficOverCarrier(t, env, ln)
	if len(proxy.Connects()) == 0 {
		t.Fatal("the carrier did not go through the proxy")
	}
}

// A plain-HTTP forward proxy with no CONNECT: the one route a WebSocket cannot
// take at all. The carrier is http://, so it carries no token.
func TestCCBOverHTTPCarrierThroughForwardProxyWithNoCONNECT(t *testing.T) {
	proxy := proxytest.StartHTTP(t, proxytest.HTTPOptions{NoConnect: true})
	wsURL, ln := heldCarrier(t, "ws")
	env := httpsCarrierEnv{listenURL: wsURL, nextHop: pollURL(wsURL), proxyFn: proxy.ProxyFunc(), unauth: true}
	runCCBTrafficOverCarrier(t, env, ln)
	if _, fwd, _, _ := proxy.Stats(); fwd == 0 {
		t.Fatal("no request crossed the forward proxy")
	}
}

// Directly, with nothing in the way, the carrier runs over HTTP/2.
func TestCCBOverHTTPSCarrierDirect(t *testing.T) {
	serverTLS, clientTLS := proxytest.SelfSignedTLS(t)
	wssURL, ln := heldCarrier(t, "wss")
	env := httpsCarrierEnv{listenURL: wssURL, nextHop: pollURL(wssURL), serverTLS: serverTLS, clientTLS: clientTLS, proxyFn: wscarrier.NoProxy}
	runCCBTrafficOverCarrier(t, env, ln)
}

// With CCB_CARRIER_FALLBACK = https a wss:// next hop whose upgrade the proxy
// refuses carries on over HTTPS requests to the same URL.
func TestWSSCarrierFallsBackToHTTPS(t *testing.T) {
	env, ln, proxy := interceptedEnv(t, proxytest.HTTPOptions{})
	env.nextHop = env.listenURL // wss://
	env.fallback = true
	runCCBTrafficOverCarrier(t, env, ln)
	if _, _, _, upgrades := proxy.Stats(); upgrades == 0 {
		t.Fatal("the proxy refused no upgrade, so nothing fell back")
	}
}

// The health check, for an https:// carrier through a buffering proxy: every
// stage passes, the buffering is a warning, and the far broker answers.
func TestHTTPSCarrierHealthCheckWarnsOfBuffering(t *testing.T) {
	env, ln, _ := interceptedEnv(t, proxytest.HTTPOptions{Buffer: true})
	_, _, stopOut := startOutsideHTTPCarrierCCB(t, env, ln, nil)
	defer stopOut()
	_, insideSrv, _, stopIn := startInsideWSSCCBConfig(t, insideCarrierConfig(env))
	defer stopIn()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res := insideSrv.CheckCarrier(ctx)
	t.Log("\n" + res.String())
	if err := res.Err(); err != nil {
		t.Fatalf("health check failed: %v", err)
	}
	if st := stageNamed(t, res, httpcarrier.StageStreaming); !st.Warning {
		t.Errorf("a buffering path was not a warning at the streaming stage: %+v", st)
	}
	if st := stageNamed(t, res, StageFarBroker); st.Err != nil || st.Skipped {
		t.Errorf("the far broker stage did not pass: %+v", st)
	}
}

// For a wss:// next hop whose upgrade is refused in the path, the check fails
// at the upgrade and says the HTTPS carrier would work; with fallback on, it
// passes.
func TestWSSHealthCheckReportsWhetherFallbackHelps(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		name := "fallback-off"
		if fallback {
			name = "fallback-on"
		}
		t.Run(name, func(t *testing.T) {
			env, ln, _ := interceptedEnv(t, proxytest.HTTPOptions{})
			env.nextHop = env.listenURL
			env.fallback = fallback
			_, _, stopOut := startOutsideHTTPCarrierCCB(t, env, ln, nil)
			defer stopOut()
			_, insideSrv, _, stopIn := startInsideWSSCCBConfig(t, insideCarrierConfig(env))
			defer stopIn()

			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			res := insideSrv.CheckCarrier(ctx)
			t.Log("\n" + res.String())
			if st := stageNamed(t, res, httpcarrier.StageSession); st.Err != nil {
				t.Fatalf("the HTTPS session stage failed through a proxy that only refuses upgrades: %v", st.Err)
			}
			up := stageNamed(t, res, wscarrier.StageUpgrade)
			if !fallback {
				if res.OK() || up.Err == nil {
					t.Fatal("the check passed although the upgrade was refused and fallback is off")
				}
				if !strings.Contains(up.Advice, "CCB_CARRIER_FALLBACK") {
					t.Errorf("the upgrade failure does not suggest the fallback: %q", up.Advice)
				}
				return
			}
			if err := res.Err(); err != nil {
				t.Fatalf("with fallback on the check failed: %v", err)
			}
			if !up.Warning {
				t.Errorf("the refused upgrade was not downgraded to a warning: %+v", up)
			}
			if st := stageNamed(t, res, StageFarBroker); st.Err != nil || st.Skipped {
				t.Errorf("the far broker was not reached over the fallback: %+v", st)
			}
		})
	}
}

func stageNamed(t *testing.T, res wscarrier.ProbeResult, name wscarrier.Stage) wscarrier.StageResult {
	t.Helper()
	for _, st := range res.Stages {
		if st.Stage == name {
			return st
		}
	}
	t.Fatalf("no %s stage in the report", name)
	return wscarrier.StageResult{}
}
