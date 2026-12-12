package main

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/golang-htcondor/authz"
)

// collectorUpdate is one command a fake collector received.
type collectorUpdate struct {
	cmd int
	ad  *classad.ClassAd
}

// fakeCollector is a CEDAR server that takes UPDATE_AD_GENERIC and
// INVALIDATE_ADS_GENERIC and hands each ad to the test.
func fakeCollector(t *testing.T) (addr string, updates <-chan collectorUpdate) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := cedarserver.New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: security.SecurityOptional,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityOptional,
		SessionCache:   security.NewSessionCache(),
	})
	ch := make(chan collectorUpdate, 64)
	for _, cmd := range []commands.CommandType{commands.UPDATE_AD_GENERIC, commands.INVALIDATE_ADS_GENERIC} {
		srv.Handle(int(cmd), func(ctx context.Context, c *cedarserver.Conn) error {
			ad, err := message.NewMessageFromStream(c.Stream).GetClassAd(ctx)
			if err != nil {
				return err
			}
			ch <- collectorUpdate{cmd: int(cmd), ad: ad}
			return nil
		}, "ALLOW")
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	return fmt.Sprintf("<%s>", ln.Addr().String()), ch
}

// nextUpdate returns the next command of kind cmd the collector receives.
func nextUpdate(t *testing.T, updates <-chan collectorUpdate, cmd commands.CommandType) *classad.ClassAd {
	t.Helper()
	timeout := time.After(20 * time.Second)
	for {
		select {
		case u := <-updates:
			if u.cmd == int(cmd) {
				return u.ad
			}
		case <-timeout:
			t.Fatalf("the collector received no command %d", cmd)
			return nil
		}
	}
}

// TestBrokerAdvertises: an outside broker sends its ad to the collector by
// default, with its address and its statistics; CCB_ADVERTISE = false on
// reconfig withdraws it, and true sends it again.
func TestBrokerAdvertises(t *testing.T) {
	coll, updates := fakeCollector(t)
	knobs := map[string]string{
		"COLLECTOR_HOST": coll,
		"CCB_NAME":       "ccb-under-test@example.org",
		"ALLOW_READ":     "*",
		"ALLOW_DAEMON":   "*",
	}
	b := startTestBroker(t, knobs)
	if !b.request(b.as("alice@pool")) {
		t.Fatal("CCB_REQUEST refused")
	}

	ad := nextUpdate(t, updates, commands.UPDATE_AD_GENERIC)
	for attr, want := range map[string]string{
		"MyType":    adType,
		"Name":      "ccb-under-test@example.org",
		"MyAddress": "<" + b.addr + ">",
	} {
		if got, _ := ad.EvaluateAttrString(attr); got != want {
			t.Errorf("%s = %q, want %q", attr, got, want)
		}
	}
	for _, attr := range []string{"CCBEndpointsConnected", "CCBRequests", "RecentCCBRequestsNotFound", "CCBLockoutsActive", "DaemonStartTime"} {
		if _, ok := ad.EvaluateAttrInt(attr); !ok {
			t.Errorf("the ad has no %s", attr)
		}
	}

	knobs["CCB_ADVERTISE"] = "false"
	b.writeConfig(knobs)
	if !b.reconfig(b.as(authz.FamilyFQU)) {
		t.Fatal("DC_RECONFIG refused")
	}
	inv := nextUpdate(t, updates, commands.INVALIDATE_ADS_GENERIC)
	if got, _ := inv.EvaluateAttrString("TargetType"); got != adType {
		t.Errorf("invalidation TargetType = %q, want %q", got, adType)
	}
	if got, _ := inv.EvaluateAttrString("Name"); got != "ccb-under-test@example.org" {
		t.Errorf("invalidation Name = %q", got)
	}

	knobs["CCB_ADVERTISE"] = "true"
	b.writeConfig(knobs)
	if !b.reconfig(b.as(authz.FamilyFQU)) {
		t.Fatal("DC_RECONFIG refused")
	}
	ad = nextUpdate(t, updates, commands.UPDATE_AD_GENERIC)
	// The request made before is still counted: the statistics outlive the
	// advertisement.
	if n, _ := ad.EvaluateAttrInt("CCBRequestsNotFound"); n != 1 {
		t.Errorf("CCBRequestsNotFound = %d after re-enabling, want 1", n)
	}
}

// TestAdvertiseDefault: an outside broker advertises unless told not to; an
// inside broker does not unless told to.
func TestAdvertiseDefault(t *testing.T) {
	for _, tc := range []struct {
		knob   string
		inside bool
		want   bool
	}{
		{"", false, true},
		{"", true, false},
		{"false", false, false},
		{"true", true, true},
	} {
		cfg := mapGetter{}
		if tc.knob != "" {
			cfg["CCB_ADVERTISE"] = tc.knob
		}
		if got := advertiseEnabled(cfg, tc.inside); got != tc.want {
			t.Errorf("CCB_ADVERTISE=%q inside=%v: advertise %v, want %v", tc.knob, tc.inside, got, tc.want)
		}
	}
}

type mapGetter map[string]string

func (m mapGetter) Get(k string) (string, bool) { v, ok := m[k]; return v, ok }

// TestRoutable: MyAddress is replaced by the public address only when that
// is something a peer can dial.
func TestRoutable(t *testing.T) {
	for addr, want := range map[string]bool{
		"ccb.example.org:9618":                  true,
		"10.0.0.1:9618?sock=collector":          true,
		"0.0.0.0:9618":                          false,
		"[::]:9618":                             false,
		"":                                      false,
		"ccb.example.org:9618?alias=ccb.public": true,
	} {
		if got := routable(addr); got != want {
			t.Errorf("routable(%q) = %v, want %v", addr, got, want)
		}
	}
}
