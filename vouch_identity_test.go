package ccbserver

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
)

// Only a peer that authenticated as a real identity -- not anonymous,
// unmapped or CLAIMTOBE -- vouches for its source by registering or by
// authorizing a carrier pipe, as vouches judges an audit event.
func TestNegotiatedRealIdentity(t *testing.T) {
	conn := func(auth bool, user, method string) *cedarserver.Conn {
		return &cedarserver.Conn{Negotiation: &security.SecurityNegotiation{
			Authentication: auth, User: user, NegotiatedAuth: security.AuthMethod(method)}}
	}
	for _, tc := range []struct {
		c    *cedarserver.Conn
		want bool
	}{
		{conn(true, "condor@pool.example", "IDTOKENS"), true},
		{conn(true, "condor@pool.example", "SSL"), true},
		{conn(true, "condor@pool.example", "CLAIMTOBE"), false},
		{conn(true, "anonymous@pool.example", "IDTOKENS"), false},
		{conn(true, "condor@pool.example@unmapped", "SSL"), false},
		{conn(false, "condor@pool.example", "IDTOKENS"), false},
		{&cedarserver.Conn{}, false},
	} {
		if got := negotiatedRealIdentity(tc.c); got != tc.want {
			t.Errorf("%+v: real identity = %v, want %v", tc.c.Negotiation, got, tc.want)
		}
	}
}

// A pipe authorized by a command from a real identity, or by a verified
// token, vouches for its source; one authorized by any other command does
// not.
func TestPipeAuthorizationVouchesOnlyARealIdentity(t *testing.T) {
	a, lm, _ := newAdmitter(t, lockoutLimits(BanEnforce), 0)
	claimed := mustAdmit(t, a, "198.51.100.1:1")
	claimed.commandAuthorizes(false)
	claimed.Authorized()
	if repVouched(lm, "198.51.100.1") {
		t.Fatal("a pipe authorized as a claimed identity vouched for its source")
	}
	real := mustAdmit(t, a, "198.51.100.2:1")
	real.commandAuthorizes(true)
	real.Authorized()
	if !repVouched(lm, "198.51.100.2") {
		t.Fatal("a pipe authorized as a real identity did not vouch for its source")
	}
	token := mustAdmit(t, a, "198.51.100.3:1")
	token.Authorized()
	if !repVouched(lm, "198.51.100.3") {
		t.Fatal("a pipe authorized by its token did not vouch for its source")
	}
}

// Through a real broker: a registration made as CLAIMTOBE does not vouch for
// its source; the same registration with any identity allowed to vouch does.
func TestClaimedRegistrationDoesNotVouch(t *testing.T) {
	for _, anyIdentity := range []bool{false, true} {
		rec := &logCatcher{}
		srv, _ := startAdmissionBroker(t, lockoutLimits(BanEnforce), func(c *Config) {
			c.anyIdentityVouches = anyIdentity
			c.Logger = slog.New(rec)
		})
		lis := ccb.NewListener(ccb.ListenerConfig{
			BrokerAddr:        srv.cfg.PublicAddress,
			Security:          claimSec(),
			Name:              "claimed",
			HeartbeatInterval: 30 * time.Second,
			Handler:           func(c net.Conn, _ ccb.InboundMeta) { _ = c.Close() },
		})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = lis.Run(ctx) }()
		// Logged after the registration vouches, or does not.
		waitUntil(t, "the registration", func() bool { return rec.saw("target registered") })
		if got := repVouched(srv.limits, "127.0.0.1"); got != anyIdentity {
			t.Errorf("any identity vouches = %v: a CLAIMTOBE registration vouched = %v", anyIdentity, got)
		}
		cancel()
		<-done
	}
}

// Through a real broker: a carrier pipe authorized by a CLAIMTOBE command
// gets an authorized pipe's limits but does not vouch for its source.
func TestPipeClaimedDoesNotVouch(t *testing.T) {
	srv, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), nil)
	authorizedPipe(t, wsURL)
	waitUntil(t, "the pipe to be authorized", func() bool { return pendingFrom(srv.limits, "127.0.0.1") == 0 })
	if repVouched(srv.limits, "127.0.0.1") {
		t.Fatal("a pipe authorized as CLAIMTOBE vouched for its source")
	}
}

// A vouched-for source past seven eighths may hold twice its fair share, and
// no more, even with room under the cap.
func TestVouchedShareIsBounded(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Default.MaxPendingBytesClass = 100 * mib
	lm, _, _ := newRepLimiter(t, l)
	for i := range 40 {
		mustReserve(t, lm.newByteAccount(ep(fmt.Sprintf("198.51.%d.1", 100+i)), ""), 2*mib) // 80 MiB
	}
	release := lm.rep.registered(ep("203.0.113.1"))
	defer release()
	v := lm.newByteAccount(ep("203.0.113.1"), "")
	var got int64
	for v.Reserve(256<<10) == nil {
		got += 256 << 10
	}
	// Twice a share of 100/42 MiB is under the 7.5 MiB below seven eighths:
	// it stops there, well short of fifteen sixteenths (13.75 MiB).
	if got > 8*mib {
		t.Fatalf("a vouched source took %d MiB past seven eighths, more than twice its share", got/mib)
	}
}
