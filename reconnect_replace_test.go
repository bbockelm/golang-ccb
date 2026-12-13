package ccbserver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client"
)

// TestReconnectReplacesOpenConnection: a target that reclaims its ccbid while
// its previous connection is still open keeps the new registration. The
// broker closes the previous connection, and that connection ending does not
// remove the registration that replaced it.
func TestReconnectReplacesOpenConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	logs := &logCatcher{}
	srv, err := New(Config{PublicAddress: addr, Security: plaintextSec(), RequestTimeout: time.Second, Logger: slog.New(logs)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	// The first registration, its connection kept to watch it.
	sec := plaintextSec()
	sec.Command = ccb.CommandRegister
	old, err := client.ConnectAndAuthenticate(ctx, addr, sec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = old.Close() }()
	if err := ccb.WriteControlAd(ctx, old.GetStream(), ccb.NewAd(map[string]any{
		ccb.AttrCommand: ccb.CommandRegister, ccb.AttrName: "r",
	})); err != nil {
		t.Fatal(err)
	}
	reply, err := ccb.ReadControlAd(ctx, old.GetStream())
	if err != nil {
		t.Fatal(err)
	}
	contact, cookie := ccb.AdString(reply, ccb.AttrCCBID), ccb.AdString(reply, ccb.AttrClaimID)

	again, _, ok, _ := rawRegister(t, addr, nil, map[string]any{
		ccb.AttrName: "r", ccb.AttrCCBID: contact, ccb.AttrClaimID: cookie,
	})
	if !ok || again != contact {
		t.Fatalf("reclaim: %q %v", again, ok)
	}

	// The broker closes the previous connection.
	rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
	defer rcancel()
	if _, err := ccb.ReadControlAd(rctx, old.GetStream()); err == nil || errors.Is(err, context.DeadlineExceeded) || rctx.Err() != nil {
		t.Errorf("the previous connection was not closed by the broker: %v", err)
	}
	_ = old.Close()
	waitFor(t, "the previous connection's handler to finish", func() bool {
		return logs.saw("target's previous connection closed") || logs.saw("target deregistered")
	})

	_, id, _ := strings.Cut(contact, "#")
	sec = plaintextSec()
	sec.Command = ccb.CommandRequest
	cl, err := client.ConnectAndAuthenticate(ctx, addr, sec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cl.Close() }()
	if err := ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(map[string]any{
		ccb.AttrCCBID: id, ccb.AttrClaimID: "cid", ccb.AttrMyAddress: "<127.0.0.1:1>",
	})); err != nil {
		t.Fatal(err)
	}
	res, err := ccb.ReadControlAd(ctx, cl.GetStream())
	if err != nil {
		t.Fatal(err)
	}
	if es := ccb.AdString(res, ccb.AttrErrorString); strings.Contains(es, "no target registered") {
		t.Errorf("the registration that replaced the previous connection is gone: %q", es)
	}
	if !logs.saw("target's previous connection closed") {
		logs.dump(t, "broker")
		t.Error("the previous connection's end was logged as a deregistration")
	}
}
