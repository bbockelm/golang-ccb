package ccbserver

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client"
)

// sendRawRequest sends one CCB_REQUEST carrying exactly the given attributes to
// the broker named by contact, and returns the reply's Result and ErrorString.
func sendRawRequest(t *testing.T, contact string, attrs map[string]any) (bool, string) {
	t.Helper()
	broker, id, ok := addresses.SplitCCBContact(contact)
	if !ok {
		t.Fatalf("bad contact %q", contact)
	}
	attrs[ccb.AttrCCBID] = id

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sec := plaintextSec()
	sec.Command = ccb.CommandRequest
	cl, err := client.ConnectAndAuthenticate(ctx, broker, sec)
	if err != nil {
		t.Fatalf("connect to %s: %v", broker, err)
	}
	defer cl.Close()
	if err := ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(attrs)); err != nil {
		t.Fatalf("send request: %v", err)
	}
	reply, err := ccb.ReadControlAd(ctx, cl.GetStream())
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	result, _ := ccb.AdBool(reply, ccb.AttrResult)
	return result, ccb.AdString(reply, ccb.AttrErrorString)
}

// HTCondor 26.3 sends this from a requester with a public address to a target
// it can reach only through a tunnel: streaming required, and MyAddress present
// but empty, because the requester is not behind a CCB. The broker answers a
// streaming request on the request's own connection and never uses MyAddress.
func TestStreamingRequestWithEmptyReturnAddress(t *testing.T) {
	brokerAddr, rec, stopSrv := startTestServerWithLog(t)
	defer stopSrv()
	contact, stopTgt := startCedarTarget(t, brokerAddr, make(chan struct{}, 1))
	defer stopTgt()

	ok, errStr := sendRawRequest(t, contact, map[string]any{
		ccb.AttrClaimID:              "public-requester",
		ccb.AttrName:                 "schedd on a public address",
		ccb.AttrMyAddress:            "",
		ccb.AttrCCBStreamingRequired: true,
	})
	if !ok || errStr != "" {
		t.Fatalf("broker refused the request: Result=%v %q", ok, errStr)
	}
	// The reply is written before the splice is logged.
	if !rec.sawWithin("proxy splice established", 5*time.Second) {
		t.Fatal("broker did not log a streaming proxy splice")
	}
}

// A standard request is answered by the target connecting to MyAddress, so
// without one there is nothing to do.
func TestStandardRequestNeedsReturnAddress(t *testing.T) {
	brokerAddr, _, stopSrv := startTestServerWithLog(t)
	defer stopSrv()
	contact, stopTgt := startCedarTarget(t, brokerAddr, make(chan struct{}, 1))
	defer stopTgt()

	ok, errStr := sendRawRequest(t, contact, map[string]any{
		ccb.AttrClaimID:   "no-return-address",
		ccb.AttrName:      "requester",
		ccb.AttrMyAddress: "",
	})
	if ok || !strings.Contains(errStr, "missing MyAddress") {
		t.Fatalf("reply Result=%v %q, want a missing MyAddress refusal", ok, errStr)
	}
}
