package ccbserver

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// claimSec authenticates both ends with CLAIMTOBE: an authenticated CEDAR
// session without any credential setup.
func claimSec() *security.SecurityConfig {
	return &security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthClaimToBe},
		Authentication: security.SecurityRequired,
		Encryption:     security.SecurityRequired,
		Integrity:      security.SecurityRequired,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		UIDDomain:      "pool",
		SessionCache:   security.NewSessionCache(),
		RemoteVersion:  testStreamingVersion,
	}
}

// startNoTokenBroker starts an outside broker whose carrier takes no token,
// with sec for CEDAR and the given pipe probation, and returns the carrier's
// https-carrier URL (plaintext).
func startNoTokenBroker(t *testing.T, sec func() *security.SecurityConfig, probation time.Duration) string {
	t.Helper()
	wsURL, ln := heldCarrier(t, "ws")
	cl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		PublicAddress:          cl.Addr().String(),
		Security:               sec(),
		RequestTimeout:         5 * time.Second,
		CarrierListen:          wsURL,
		CarrierInner:           ln,
		CarrierUnauthenticated: true,
		CarrierPipeProbation:   probation,
		// So CCB_PROXY_CONNECT is served, and can authorize a pipe.
		OutboundProxy:           true,
		OutboundTargetAllowlist: []string{"127.0.0.1/32"},
		Logger:                  slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, cl) }()
	return pollURL(wsURL)
}

// pipeAfterCommand opens a carrier pipe to url, runs one CEDAR handshake for
// command over a stream of it as sec, and returns the pipe's dialer.
func pipeAfterCommand(t *testing.T, url string, sec *security.SecurityConfig, command int) *carrier.MuxDialer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pipe, err := httpcarrier.Dial(ctx, httpcarrier.DialConfig{URL: url, Unauthenticated: true, Proxy: wscarrier.NoProxy, Hold: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	md, err := carrier.NewMuxDialer(pipe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = md.Close() })
	conn, err := md.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	cfg := *sec
	cfg.Command = command
	stm := stream.NewStream(conn)
	if _, err := security.NewAuthenticator(&cfg, stm).ClientHandshake(ctx); err != nil {
		t.Fatalf("handshake for command %d: %v", command, err)
	}
	if command == ccb.CommandRequest {
		// The broker reads the request before authorizing it, so send one --
		// for a target that does not exist -- and read its answer: by then the
		// request has been authorized.
		req := ccb.NewAd(map[string]any{
			ccb.AttrCCBID:     "999",
			ccb.AttrClaimID:   "probe",
			ccb.AttrName:      "authorization test",
			ccb.AttrMyAddress: "<127.0.0.1:1>",
		})
		if err := ccb.WriteControlAd(ctx, stm, req); err != nil {
			t.Fatalf("writing the request: %v", err)
		}
		if _, err := ccb.ReadControlAd(ctx, stm); err != nil {
			t.Fatalf("reading the answer to the request: %v", err)
		}
	}
	return md
}

// Without a token, a carrier pipe is kept past its probation only once a
// command over it is authorized at DAEMON or an ADVERTISE level by a peer that
// authenticated: CCB_REGISTER and CCB_PROXY_CONNECT count -- the latter is all
// an inside broker that only tunnels out ever sends -- while a READ-level
// CCB_REQUEST does not, nor does a register on a session that did not
// authenticate.
func TestPipeProbationRequiresAnAuthorizedCommand(t *testing.T) {
	const probation = time.Second
	authURL := startNoTokenBroker(t, claimSec, probation)
	openURL := startNoTokenBroker(t, plaintextSec, probation)

	registered := pipeAfterCommand(t, authURL, claimSec(), ccb.CommandRegister)
	proxied := pipeAfterCommand(t, authURL, claimSec(), ccb.CommandProxyConnect)
	requested := pipeAfterCommand(t, authURL, claimSec(), ccb.CommandRequest)
	unauthenticated := pipeAfterCommand(t, openURL, plaintextSec(), ccb.CommandRegister)

	time.Sleep(3 * probation) // past the probation, with room to act on it
	if registered.Closed() {
		t.Error("a pipe whose peer registered, authenticated, was closed by its probation")
	}
	if proxied.Closed() {
		t.Error("a pipe whose peer sent an authenticated CCB_PROXY_CONNECT was closed by its probation")
	}
	if !requested.Closed() {
		t.Error("a pipe whose only command was a READ-level CCB_REQUEST outlived its probation")
	}
	if !unauthenticated.Closed() {
		t.Error("a pipe whose peer registered without authenticating outlived its probation")
	}
}

// An inside broker that authenticates registers over a carrier without a
// token and keeps its pipe past the probation: one carrier session, still
// carrying traffic.
func TestInsideBrokerKeepsItsPipeWithoutAToken(t *testing.T) {
	const probation = 2 * time.Second
	url := startNoTokenBroker(t, claimSec, probation)
	cfg := Config{
		Security:       claimSec(),
		RequestTimeout: 5 * time.Second,
		Upstream: &UpstreamConfig{
			BrokerAddr:        url,
			Security:          claimSec(),
			HeartbeatInterval: 30 * time.Second,
		},
		CarrierUnauthenticated: true,
		CarrierProxy:           wscarrier.NoProxy,
	}
	_, insideSrv, insideRec, stop := startInsideWSSCCBConfig(t, cfg)
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := insideSrv.WaitTunnelReady(ctx); err != nil {
		t.Fatalf("the inside broker never registered: %v", err)
	}
	time.Sleep(2 * probation)
	if n := insideRec.count("carrier session established"); n != 1 {
		t.Fatalf("the inside broker established %d carrier sessions across the probation, want 1", n)
	}
	if insideSrv.TunnelContact() == "" {
		t.Fatal("the tunnel has no contact after the probation")
	}
}
