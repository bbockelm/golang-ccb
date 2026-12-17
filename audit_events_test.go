package ccbserver

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	htaudit "github.com/htcondor/golang-htcondor/audit"
)

// startAuditServer starts a broker recording ev in a fake journal. mod, if
// set, adjusts the configuration first.
func startAuditServer(t *testing.T, ev AuditEvents, mod func(*Config)) (string, *Server, *fakeJournal) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	j := &fakeJournal{}
	cfg := Config{
		PublicAddress:  ln.Addr().String(),
		Security:       plaintextSec(),
		RequestTimeout: 5 * time.Second,
		AuditJournal:   j,
		AuditEvents:    ev,
	}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln.Addr().String(), srv, j
}

// rawRegister sends one CCB_REGISTER carrying attrs and returns the contact
// and reconnect cookie the broker answered with; ok is false when it
// refused. The registration lives until the test ends or drop is called.
func rawRegister(t *testing.T, addr string, sec *security.SecurityConfig, attrs map[string]any) (contact, cookie string, ok bool, drop func()) {
	t.Helper()
	if sec == nil {
		sec = plaintextSec()
	}
	sec.Command = ccb.CommandRegister
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cl, err := client.ConnectAndAuthenticate(ctx, addr, sec)
	if err != nil {
		// Refused in the handshake: cedar's own authz.denied record, not ours.
		return "", "", false, func() {}
	}
	t.Cleanup(func() { _ = cl.Close() })
	drop = func() { _ = cl.Close() }
	attrs[ccb.AttrCommand] = ccb.CommandRegister
	if err := ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(attrs)); err != nil {
		return "", "", false, drop
	}
	reply, err := ccb.ReadControlAd(ctx, cl.GetStream())
	if err != nil {
		return "", "", false, drop
	}
	return ccb.AdString(reply, ccb.AttrCCBID), ccb.AdString(reply, ccb.AttrClaimID), true, drop
}

// rawProxyConnect sends one CCB_PROXY_CONNECT carrying attrs and reads the
// reply, whatever it is.
func rawProxyConnect(t *testing.T, addr string, attrs map[string]any) {
	t.Helper()
	sec := plaintextSec()
	sec.Command = ccb.CommandProxyConnect
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cl, err := client.ConnectAndAuthenticate(ctx, addr, sec)
	if err != nil {
		t.Fatalf("connect to %s: %v", addr, err)
	}
	defer func() { _ = cl.Close() }()
	if err := ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(attrs)); err != nil {
		t.Fatalf("send proxy-connect: %v", err)
	}
	_, _ = ccb.ReadControlAd(ctx, cl.GetStream())
}

// waitEvents waits until j holds n records of typ and returns them.
func waitEvents(t *testing.T, j *fakeJournal, typ string, n int) []htaudit.AppEvent {
	t.Helper()
	waitFor(t, fmt.Sprintf("%d %s records", n, typ), func() bool { return len(j.of(typ)) >= n })
	return j.of(typ)
}

func detail(e htaudit.AppEvent, k string) any { return e.Details[k] }

func TestAuditRegistrations(t *testing.T) {
	addr, _, j := startAuditServer(t, AuditEvents{Registrations: true}, nil)

	contact, cookie, ok, drop := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "slot1@node7"})
	if !ok || cookie == "" {
		t.Fatal("first registration refused")
	}
	id := fmt.Sprint(contactID(t, contact))
	e := waitEvents(t, j, recordRegister, 1)[0]
	if e.Outcome != htaudit.OutcomeSuccess || e.Reason != "new" || e.Subject != id {
		t.Errorf("new registration = %+v, want success/new for ccbid %s", e, id)
	}
	if detail(e, "Name") != "slot1@node7" || detail(e, "Contact") != contact || detail(e, "Authenticated") != false {
		t.Errorf("new registration details = %v", e.Details)
	}
	if e.Actor != "" || !strings.HasPrefix(e.Peer, "127.0.0.1:") {
		t.Errorf("new registration actor %q peer %q, want no actor and the client's address", e.Actor, e.Peer)
	}
	drop()

	// The same daemon back with its cookie keeps its ccbid.
	if c, _, ok, _ := rawRegister(t, addr, nil, map[string]any{
		ccb.AttrName: "slot1@node7", ccb.AttrCCBID: contact, ccb.AttrClaimID: cookie,
	}); !ok || c != contact {
		t.Fatalf("reconnect got %q (ok=%v), want %q", c, ok, contact)
	}
	e = waitEvents(t, j, recordRegister, 2)[1]
	if e.Outcome != htaudit.OutcomeSuccess || e.Reason != "reconnect" || e.Subject != id ||
		detail(e, "ClaimedCCBID") != contact || detail(e, "ReconnectRefused") != nil {
		t.Errorf("reconnect = %+v, want success/reconnect for ccbid %s", e, id)
	}

	// Claims that do not hold get a new ccbid and say why.
	for i, tc := range []struct {
		attrs map[string]any
		why   string
	}{
		{map[string]any{ccb.AttrCCBID: contact, ccb.AttrClaimID: "wrong-cookie"}, reconnectBadCookie},
		{map[string]any{ccb.AttrCCBID: addr + "#999999", ccb.AttrClaimID: cookie}, reconnectUnknownCCBID},
		{map[string]any{ccb.AttrCCBID: contact}, reconnectNoCookie},
		{map[string]any{ccb.AttrCCBID: "not a contact", ccb.AttrClaimID: cookie}, reconnectBadContact},
	} {
		tc.attrs[ccb.AttrName] = "squatter"
		if _, _, ok, _ := rawRegister(t, addr, nil, tc.attrs); !ok {
			t.Fatalf("%s: registration refused", tc.why)
		}
		e = waitEvents(t, j, recordRegister, 3+i)[2+i]
		if e.Outcome != htaudit.OutcomeSuccess || e.Reason != "new" || e.Subject == id ||
			detail(e, "ReconnectRefused") != tc.why || detail(e, "ClaimedCCBID") != tc.attrs[ccb.AttrCCBID] {
			t.Errorf("%s: record = %+v", tc.why, e)
		}
	}
}

// startEmbeddedAuditServer serves the broker's commands on a host command
// server with no policy of its own, as a daemon embedding the CCB does, so
// the broker's Authorizer is applied by its handlers rather than in the
// handshake.
func startEmbeddedAuditServer(t *testing.T, ev AuditEvents, authz func(perm, peer, user string) bool) (string, *fakeJournal) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	j := &fakeJournal{}
	srv, err := New(Config{
		PublicAddress:  ln.Addr().String(),
		Security:       plaintextSec(),
		RequestTimeout: 5 * time.Second,
		Authorizer:     authz,
		AuditJournal:   j,
		AuditEvents:    ev,
	})
	if err != nil {
		t.Fatal(err)
	}
	host := cedarserver.New(plaintextSec())
	srv.RegisterOn(host)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.StartBackground(ctx)
	go func() { _ = host.Serve(ctx, ln) }()
	return ln.Addr().String(), j
}

func TestAuditRegistrationRefused(t *testing.T) {
	t.Run("not authorized", func(t *testing.T) {
		addr, j := startEmbeddedAuditServer(t, AuditEvents{Registrations: true},
			func(perm, _, _ string) bool { return perm == "READ" })
		if _, _, ok, _ := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "x"}); ok {
			t.Fatal("registration was answered")
		}
		e := waitEvents(t, j, recordRegister, 1)[0]
		if e.Outcome != htaudit.OutcomeDenied || e.Reason != auditReasonNotAuthorized || e.Subject != "" {
			t.Errorf("record = %+v, want denied/%s", e, auditReasonNotAuthorized)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		addr, _, j := startAuditServer(t, AuditEvents{Registrations: true}, nil)
		sec := plaintextSec()
		sec.Command = ccb.CommandRegister
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cl, err := client.ConnectAndAuthenticate(ctx, addr, sec)
		if err != nil {
			t.Fatal(err)
		}
		_ = cl.Close() // the command, and no ad
		e := waitEvents(t, j, recordRegister, 1)[0]
		if e.Outcome != htaudit.OutcomeFailure || e.Reason != auditUnreadable {
			t.Errorf("record = %+v, want failure/%s", e, auditUnreadable)
		}
	})
	// The broker's own server applies the policy in the handshake, before
	// the command is read: cedar records that refusal, and there is nothing
	// of the broker's to add.
	t.Run("refused in the handshake", func(t *testing.T) {
		addr, _, j := startAuditServer(t, AuditEvents{Registrations: true}, func(c *Config) {
			c.Authorizer = func(perm, _, _ string) bool { return perm == "READ" }
		})
		if _, _, ok, _ := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "x"}); ok {
			t.Fatal("registration was answered")
		}
		if n := len(j.all()); n != 0 {
			t.Errorf("%d records for a command never dispatched", n)
		}
	})
	t.Run("limited", func(t *testing.T) {
		addr, _, j := startAuditServer(t, AuditEvents{Registrations: true}, func(c *Config) {
			c.Limits = Limits{LimitLoopback: true, Default: ClassLimits{Register: Rate{PerSecond: 0.001, Burst: 1}}}
		})
		if _, _, ok, _ := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "first"}); !ok {
			t.Fatal("first registration refused")
		}
		if _, _, ok, _ := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "second"}); ok {
			t.Fatal("second registration was answered")
		}
		e := waitEvents(t, j, recordRegister, 2)[1]
		if e.Outcome != htaudit.OutcomeDenied || e.Reason != "limited" || detail(e, "LimitScope") != "per-source" || detail(e, "Limit") == nil {
			t.Errorf("record = %+v, want denied/limited naming the per-source limit", e)
		}
	})
}

// An authenticated registrant is the record's Actor.
func TestAuditRegistrationActor(t *testing.T) {
	claim := func() *security.SecurityConfig {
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
	addr, _, j := startAuditServer(t, AuditEvents{Registrations: true}, func(c *Config) { c.Security = claim() })
	if _, _, ok, _ := rawRegister(t, addr, claim(), map[string]any{ccb.AttrName: "authd"}); !ok {
		t.Fatal("registration refused")
	}
	e := waitEvents(t, j, recordRegister, 1)[0]
	if !strings.HasSuffix(e.Actor, "@pool") || detail(e, "Authenticated") != true || detail(e, "AuthMethod") != "CLAIMTOBE" {
		t.Errorf("record = %+v, want an authenticated CLAIMTOBE actor", e)
	}
}

// acceptAll accepts and holds connections, as a requester's return address.
func acceptAll(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return "<" + ln.Addr().String() + ">"
}

func TestAuditRequests(t *testing.T) {
	addr, _, j := startAuditServer(t, AuditEvents{Requests: true}, nil)
	contact, stop := startEchoTarget(t, addr)
	defer stop()
	id := fmt.Sprint(contactID(t, contact))
	ret := acceptAll(t)

	type want struct {
		outcome, reason, subject, mode string
	}
	for i, tc := range []struct {
		name    string
		contact string
		attrs   map[string]any
		ok      bool
		want    want
	}{
		{"standard", contact, map[string]any{ccb.AttrClaimID: "c1", ccb.AttrName: "schedd@ap", ccb.AttrMyAddress: ret},
			true, want{htaudit.OutcomeSuccess, "", id, ModeStandard}},
		{"proxy", contact, map[string]any{ccb.AttrClaimID: "c2", ccb.AttrName: "schedd@ap", ccb.AttrMyAddress: "", ccb.AttrCCBStreamingRequired: true},
			true, want{htaudit.OutcomeSuccess, "", id, ModeProxy}},
		{"no target", addr + "#4242", map[string]any{ccb.AttrClaimID: "c3", ccb.AttrName: "scanner", ccb.AttrMyAddress: ret},
			false, want{htaudit.OutcomeFailure, "no_target", "4242", ""}},
		{"bad ccbid", addr + "#42x", map[string]any{ccb.AttrClaimID: "c4", ccb.AttrMyAddress: ret},
			false, want{htaudit.OutcomeFailure, auditBadCCBID, "42x", ""}},
		{"no claim id", contact, map[string]any{ccb.AttrMyAddress: ret},
			false, want{htaudit.OutcomeFailure, auditMissingClaimID, id, ""}},
		{"no return address", contact, map[string]any{ccb.AttrClaimID: "c5", ccb.AttrMyAddress: ""},
			false, want{htaudit.OutcomeFailure, auditMissingReturnAddress, id, ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ok, msg := sendRawRequest(t, tc.contact, tc.attrs); ok != tc.ok {
				t.Fatalf("Result=%v (%q), want %v", ok, msg, tc.ok)
			}
			e := waitEvents(t, j, recordRequest, i+1)[i]
			got := want{e.Outcome, e.Reason, e.Subject, fmt.Sprint(e.Details["Mode"])}
			if tc.want.mode == "" {
				tc.want.mode = "<nil>"
			}
			if got != tc.want {
				t.Errorf("record = %+v, want %+v", got, tc.want)
			}
			if detail(e, "Op") != OpRequest || e.Peer == "" || detail(e, "Authenticated") != false {
				t.Errorf("record = %+v", e)
			}
			if tc.ok && (e.Target != "echo-target" || detail(e, "CCBID") != id || detail(e, "Name") != "schedd@ap") {
				t.Errorf("record target %q details %v, want the echo target and the requester's name", e.Target, e.Details)
			}
			if tc.name == "standard" && detail(e, "ReturnAddress") != ret {
				t.Errorf("ReturnAddress = %v, want %s", detail(e, "ReturnAddress"), ret)
			}
			if tc.name == "proxy" && detail(e, "StreamingRequired") != true {
				t.Errorf("StreamingRequired = %v", detail(e, "StreamingRequired"))
			}
		})
	}
}

// A target that never answers times the request out.
func TestAuditRequestTimeout(t *testing.T) {
	addr, _, j := startAuditServer(t, AuditEvents{Requests: true}, func(c *Config) { c.RequestTimeout = 300 * time.Millisecond })
	contact, _, ok, _ := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "silent"})
	if !ok {
		t.Fatal("registration refused")
	}
	if ok, _ := sendRawRequest(t, contact, map[string]any{ccb.AttrClaimID: "t1", ccb.AttrMyAddress: acceptAll(t)}); ok {
		t.Fatal("request to a silent target succeeded")
	}
	e := waitEvents(t, j, recordRequest, 1)[0]
	if e.Outcome != htaudit.OutcomeFailure || e.Reason != "timeout" || e.Target != "silent" {
		t.Errorf("record = %+v, want failure/timeout for the silent target", e)
	}
}

func TestAuditRequestRefused(t *testing.T) {
	t.Run("not authorized", func(t *testing.T) {
		addr, j := startEmbeddedAuditServer(t, AuditEvents{Requests: true},
			func(perm, _, _ string) bool { return perm != "READ" })
		contact, stop := startEchoTarget(t, addr)
		defer stop()
		if ok, _ := sendRawRequest(t, contact, map[string]any{ccb.AttrClaimID: "d1", ccb.AttrName: "nosy", ccb.AttrMyAddress: "<192.0.2.1:9>"}); ok {
			t.Fatal("request was granted")
		}
		e := waitEvents(t, j, recordRequest, 1)[0]
		if e.Outcome != htaudit.OutcomeDenied || e.Reason != auditReasonNotAuthorized ||
			e.Subject != fmt.Sprint(contactID(t, contact)) || detail(e, "Name") != "nosy" {
			t.Errorf("record = %+v, want denied naming what was asked", e)
		}
	})
	t.Run("limited", func(t *testing.T) {
		addr, _, j := startAuditServer(t, AuditEvents{Requests: true}, func(c *Config) {
			c.Limits = Limits{LimitLoopback: true, Default: ClassLimits{Request: Rate{PerSecond: 0.001, Burst: 1}}}
		})
		for range 2 {
			sendRawRequest(t, addr+"#7", map[string]any{ccb.AttrClaimID: "l1", ccb.AttrMyAddress: "<192.0.2.1:9>"})
		}
		evs := waitEvents(t, j, recordRequest, 2)
		if evs[0].Reason != "no_target" {
			t.Errorf("first record = %+v, want no_target", evs[0])
		}
		if e := evs[1]; e.Outcome != htaudit.OutcomeDenied || e.Reason != "limited" || detail(e, "LimitScope") != "per-source" {
			t.Errorf("second record = %+v, want denied/limited per source", e)
		}
	})
}

// With the knobs off nothing is recorded; turning them on (as a reconfig
// does) records from the next registration or request.
func TestAuditEventsOffAndOn(t *testing.T) {
	addr, srv, j := startAuditServer(t, AuditEvents{}, nil)
	contact, _, ok, _ := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "quiet"})
	if !ok {
		t.Fatal("registration refused")
	}
	sendRawRequest(t, contact, map[string]any{ccb.AttrClaimID: "o1", ccb.AttrMyAddress: ""})
	sendRawRequest(t, addr+"#4242", map[string]any{ccb.AttrClaimID: "o2", ccb.AttrMyAddress: "<192.0.2.1:9>"})
	if recs := j.all(); len(recs) != 0 {
		t.Fatalf("recorded %d events with the knobs off: %+v", len(recs), recs)
	}

	srv.SetAuditEvents(AuditEvents{Requests: true})
	if _, _, ok, _ := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "still quiet"}); !ok {
		t.Fatal("registration refused")
	}
	sendRawRequest(t, addr+"#4242", map[string]any{ccb.AttrClaimID: "o3", ccb.AttrMyAddress: "<192.0.2.1:9>"})
	waitEvents(t, j, recordRequest, 1)
	if n := len(j.of(recordRegister)); n != 0 {
		t.Errorf("recorded %d registrations with only requests on", n)
	}

	srv.SetAuditEvents(AuditEvents{Registrations: true})
	if _, _, ok, _ := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "loud"}); !ok {
		t.Fatal("registration refused")
	}
	sendRawRequest(t, addr+"#4242", map[string]any{ccb.AttrClaimID: "o4", ccb.AttrMyAddress: "<192.0.2.1:9>"})
	waitEvents(t, j, recordRegister, 1)
	if n := len(j.of(recordRequest)); n != 1 {
		t.Errorf("%d request records, want only the one made while requests were on", n)
	}
}

// No record holds a connect id or a reconnect cookie: either lets whoever
// reads the journal answer a request or take over a registration.
func TestAuditRecordsNoSecrets(t *testing.T) {
	addr, srv, j := startAuditServer(t, AuditEvents{Registrations: true, Requests: true}, func(c *Config) {
		c.OutboundProxy = true
		c.OutboundTargetAllowlist = []string{"0.0.0.0/0"}
	})
	contact, stop := startEchoTarget(t, addr)
	defer stop()
	ret := acceptAll(t)

	secrets := []string{"claim-SECRET-standard-7f3a", "claim-SECRET-proxy-91c2", "claim-SECRET-unknown-55d0", "claim-SECRET-noaddr-0b1e"}
	sendRawRequest(t, contact, map[string]any{ccb.AttrClaimID: secrets[0], ccb.AttrMyAddress: ret, ccb.AttrName: "r"})
	sendRawRequest(t, contact, map[string]any{ccb.AttrClaimID: secrets[1], ccb.AttrMyAddress: "", ccb.AttrCCBStreamingRequired: true})
	sendRawRequest(t, addr+"#4242", map[string]any{ccb.AttrClaimID: secrets[2], ccb.AttrMyAddress: ret})
	sendRawRequest(t, contact, map[string]any{ccb.AttrClaimID: secrets[3], ccb.AttrMyAddress: ""})
	secrets = append(secrets, "claim-SECRET-outbound-e4a8")
	rawProxyConnect(t, addr, map[string]any{ccb.AttrClaimID: secrets[4], ccb.AttrMyAddress: "<127.0.0.1:9>", ccb.AttrName: "o"})

	c2, cookie, ok, drop := rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "reg"})
	if !ok {
		t.Fatal("registration refused")
	}
	drop()
	rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "reg", ccb.AttrCCBID: c2, ccb.AttrClaimID: cookie})
	rawRegister(t, addr, nil, map[string]any{ccb.AttrName: "reg", ccb.AttrCCBID: c2, ccb.AttrClaimID: "cookie-SECRET-guess-3c9d"})
	secrets = append(secrets, cookie, "cookie-SECRET-guess-3c9d")

	recs := waitEvents(t, j, recordRequest, 5)
	regs := waitEvents(t, j, recordRegister, 4) // the echo target's and three raw ones
	srv.mu.Lock()
	for _, r := range srv.reconnects {
		secrets = append(secrets, r.Cookie)
	}
	srv.mu.Unlock()

	// A streaming request is recorded when its relay ends, which may be after
	// the request sent next; count, do not index.
	succeeded, reconnected := 0, 0
	for _, r := range recs {
		if r.Outcome == htaudit.OutcomeSuccess {
			succeeded++
		}
	}
	for _, r := range regs {
		if r.Reason == "reconnect" {
			reconnected++
		}
	}
	if succeeded != 2 || reconnected != 1 {
		t.Fatalf("the requests and reconnect this checks did not all succeed: %+v %+v", recs, regs)
	}
	for _, e := range j.all() {
		text := fmt.Sprintf("%#v", e) + htaudit.AppEventAd(e).String()
		for _, s := range secrets {
			if s != "" && strings.Contains(text, s) {
				t.Errorf("%s record holds secret %q: %s", e.Type, s, text)
			}
		}
	}
}

func TestAuditOutcomeMapping(t *testing.T) {
	for o, want := range map[TraceOutcome][2]string{
		TraceOK:            {htaudit.OutcomeSuccess, ""},
		TraceDenied:        {htaudit.OutcomeDenied, auditReasonNotAuthorized},
		TraceLimited:       {htaudit.OutcomeDenied, "limited"},
		TraceBadRequest:    {htaudit.OutcomeFailure, "bad_request"},
		TraceNoTarget:      {htaudit.OutcomeFailure, "no_target"},
		TraceForwardFailed: {htaudit.OutcomeFailure, "forward_failed"},
		TraceTargetFailed:  {htaudit.OutcomeFailure, "target_failed"},
		TraceTimeout:       {htaudit.OutcomeFailure, "timeout"},
		TraceUnreachable:   {htaudit.OutcomeFailure, "unreachable"},
		TraceNotReady:      {htaudit.OutcomeFailure, "not_ready"},
		TraceCancelled:     {htaudit.OutcomeFailure, "cancelled"},
		TraceError:         {htaudit.OutcomeFailure, "error"},
	} {
		if out, reason := auditOutcome(o, ""); out != want[0] || reason != want[1] {
			t.Errorf("%v -> %s/%s, want %s/%s", o, out, reason, want[0], want[1])
		}
	}
	if out, reason := auditOutcome(TraceBadRequest, auditBadCCBID); out != htaudit.OutcomeFailure || reason != auditBadCCBID {
		t.Errorf("bad request with a reason -> %s/%s", out, reason)
	}
	// A reason is only for bad requests.
	if _, reason := auditOutcome(TraceTimeout, auditBadCCBID); reason != "timeout" {
		t.Errorf("timeout with a stray reason -> %s", reason)
	}
}

func TestClip(t *testing.T) {
	if s := strings.Repeat("a", maxAuditString); clip(s) != s {
		t.Error("clip changed a string at the limit")
	}
	long := strings.Repeat("a", maxAuditString-1) + "é" // the rune straddles the limit
	if got := clip(long); got != strings.Repeat("a", maxAuditString-1) {
		t.Errorf("clip = %q, want the string cut before the split rune", got)
	}
}

func TestAuditProxyConnect(t *testing.T) {
	addr, _, j := startAuditServer(t, AuditEvents{Requests: true}, func(c *Config) {
		c.OutboundProxy = true
		c.OutboundTargetAllowlist = []string{"0.0.0.0/0"}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Loopback is never dialed.
	if err := outboundDCNop(ctx, addr, "<127.0.0.1:9>"); err == nil {
		t.Fatal("a loopback target was reached")
	}
	e := waitEvents(t, j, recordRequest, 1)[0]
	if e.Outcome != htaudit.OutcomeFailure || e.Reason != "unreachable" || e.Subject != "<127.0.0.1:9>" ||
		detail(e, "Op") != OpProxyConnect || detail(e, "Transport") != TransportDirect || detail(e, "Name") != "outbound-test" {
		t.Errorf("record = %+v, want an unreachable %s naming the address", e, OpProxyConnect)
	}

	targetIP := nonLoopbackIPv4(t)
	targetAddr, stopTgt := startCedarDialTarget(t, targetIP, make(chan struct{}, 1))
	defer stopTgt()
	if err := outboundDCNop(ctx, addr, "<"+targetAddr+">"); err != nil {
		t.Fatalf("outbound DC_NOP: %v", err)
	}
	e = waitEvents(t, j, recordRequest, 2)[1]
	if e.Outcome != htaudit.OutcomeSuccess || e.Subject != "<"+targetAddr+">" || detail(e, "Op") != OpProxyConnect {
		t.Errorf("record = %+v, want success for %s", e, targetAddr)
	}
}
