package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// serveTestBroker runs srv on a fresh loopback listener until the test ends.
func serveTestBroker(t *testing.T, ln net.Listener, srv *ccbserver.Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })
}

// carrierDir is a directory for an fs: carrier. It is removed once nothing
// writes to it any more: the brokers close their carriers in the background
// after Serve returns.
func carrierDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "htc-ccb-readiness")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		deadline := time.Now().Add(10 * time.Second)
		for {
			err := os.RemoveAll(d)
			if err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("removing %s: %v", d, err)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return d
}

// The daemon reports ready once the tunnel is, without waiting for the check
// of a carrier that is dead while another carries the registration.
func TestReadinessDoesNotWaitOnCarrierChecks(t *testing.T) {
	log, err := logging.New(&logging.Config{OutputPath: filepath.Join(t.TempDir(), "log")})
	if err != nil {
		t.Fatal(err)
	}
	dead, live := carrierDir(t), carrierDir(t)

	outLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	outside, err := ccbserver.New(ccbserver.Config{
		PublicAddress: outLn.Addr().String(),
		Security:      plaintextTestSec(),
		CarrierListen: "fs:" + live,
	})
	if err != nil {
		t.Fatal(err)
	}
	serveTestBroker(t, outLn, outside)

	inLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	inside, err := ccbserver.New(ccbserver.Config{
		PublicAddress: inLn.Addr().String(),
		Security:      plaintextTestSec(),
		Upstream: &ccbserver.UpstreamConfig{
			BrokerAddrs: []string{"fs:" + dead, "fs:" + live},
			Security:    plaintextTestSec(),
			SettleTime:  200 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	serveTestBroker(t, inLn, inside)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	returned := make(chan (<-chan struct{}), 1)
	go func() { returned <- awaitTunnel(ctx, log, inside, time.Hour) }()
	var checked <-chan struct{}
	select {
	case checked = <-returned:
	case <-time.After(30 * time.Second):
		t.Fatal("readiness waited on the dead carrier's check")
	}
	if len(inside.TunnelContacts()) == 0 {
		t.Fatal("awaitTunnel returned before the tunnel was ready")
	}
	cancel() // ends the dead carrier's check
	<-checked
}
