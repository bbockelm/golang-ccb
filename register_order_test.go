package ccbserver

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client"
)

// putHook is a ReconnectStore that runs a function on each Put.
type putHook struct {
	ReconnectStore
	put func(ReconnectRecord)
}

func (p putHook) Put(rec ReconnectRecord) { p.put(rec) }

// TestRegistrationReplyComesFirst: a request for a daemon that arrives while it
// is still registering is sent to it after the registration reply, which is
// the only thing a daemon expects to read first.
func TestRegistrationReplyComesFirst(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var srv *Server
	// The registration is in the table and not yet answered when it is saved:
	// hold it there until a request has been taken for it.
	hook := putHook{newMemoryStore(), func(rec ReconnectRecord) {
		go func() {
			sec := plaintextSec()
			sec.Command = ccb.CommandRequest
			cl, err := client.ConnectAndAuthenticate(ctx, addr, sec)
			if err != nil {
				return
			}
			defer func() { _ = cl.Close() }()
			_ = ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(map[string]any{
				ccb.AttrCCBID: "1", ccb.AttrClaimID: "cid", ccb.AttrMyAddress: "<127.0.0.1:1>",
			}))
			_, _ = ccb.ReadControlAd(ctx, cl.GetStream())
		}()
		for ctx.Err() == nil {
			srv.mu.Lock()
			n := len(srv.requests)
			srv.mu.Unlock()
			if n > 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		// Without the ordering the request would be written about now.
		time.Sleep(50 * time.Millisecond)
	}}
	srv, err = New(Config{PublicAddress: addr, Security: plaintextSec(), RequestTimeout: time.Second, ReconnectStore: hook})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx, ln) }()

	sec := plaintextSec()
	sec.Command = ccb.CommandRegister
	cl, err := client.ConnectAndAuthenticate(ctx, addr, sec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cl.Close() }()
	if err := ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(map[string]any{
		ccb.AttrCommand: ccb.CommandRegister, ccb.AttrName: "r",
	})); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int64{ccb.CommandRegister, ccb.CommandRequest} {
		ad, err := ccb.ReadControlAd(ctx, cl.GetStream())
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := ccb.AdInt(ad, ccb.AttrCommand); got != want {
			t.Fatalf("ad %d has command %d, want %d", i+1, got, want)
		}
	}
}
