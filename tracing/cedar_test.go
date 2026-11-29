package tracing

import (
	"context"
	"testing"
	"time"

	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// trustedNeg is the negotiation of an authenticated, encrypted session.
func trustedNeg(user string) *security.SecurityNegotiation {
	return &security.SecurityNegotiation{
		Authentication: true, Encryption: true, User: user, NegotiatedAuth: security.AuthIDTokens,
		HandshakeStart: time.Now().Add(-5 * time.Millisecond), HandshakeDuration: 5 * time.Millisecond,
	}
}

// trustedCmd is a command as cedar hands it to the hook for a trusted
// session, and the context cedar passes with it.
func trustedCmd(user string) (context.Context, cedarserver.TracedCommand) {
	cmd := cedarserver.TracedCommand{Command: commands.CCB_REQUEST, Negotiation: trustedNeg(user), Trace: fixedTrace, Trusted: true}
	return rpctrace.ContextWithTraceContext(context.Background(), fixedTrace), cmd
}

// ambientTrace is a span already on a context a hook is called with, as a
// host serving a connection under its own span would leave there.
var ambientTrace = rpctrace.TraceContext{
	TraceID: [16]byte{0xaa, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	SpanID:  [8]byte{0xaa, 1, 2, 3, 4, 5, 6, 7},
	Flags:   0x01,
}

func TestTrustedPeersMatching(t *testing.T) {
	cases := []struct {
		list []string
		user string
		want bool
	}{
		{nil, "condor@pool.example.org", false},
		{[]string{"*"}, "condor@pool.example.org", true},
		{[]string{"condor@pool.example.org"}, "condor@pool.example.org", true},
		{[]string{"condor@pool.example.org"}, "condor@evil.example.org", false},
		{[]string{"*@pool.example.org"}, "anyone@pool.example.org", true},
		{[]string{"*@pool.example.org"}, "anyone@evilpool.example.org", false},
		{[]string{"*@pool.example.org"}, "pool.example.org", false},
		{[]string{" condor@pool.example.org ", ""}, "condor@pool.example.org", true},
		{[]string{"*"}, "", false},
	}
	for _, tc := range cases {
		o := buildOptions([]Option{TrustedPeers(tc.list...)})
		if got := o.trust.allows(trustedNeg(tc.user)); got != tc.want {
			t.Errorf("TrustedPeers(%q).allows(%q) = %v, want %v", tc.list, tc.user, got, tc.want)
		}
	}
	o := buildOptions([]Option{TrustedPeers("*")})
	unauth := trustedNeg("condor@pool.example.org")
	unauth.Authentication = false
	if o.trust.allows(unauth) || o.trust.allows(nil) {
		t.Error("an unauthenticated peer matched *")
	}
}

// TestCommandHookTrust: the command span is the peer's child only when
// cedar trusts the context, it is on ctx, and the peer is listed.
func TestCommandHookTrust(t *testing.T) {
	cases := []struct {
		name       string
		mutate     func(ctx context.Context, cmd *cedarserver.TracedCommand) context.Context
		wantParent bool
	}{
		{"trusted and listed", func(ctx context.Context, _ *cedarserver.TracedCommand) context.Context { return ctx }, true},
		{"cedar did not trust it", func(ctx context.Context, c *cedarserver.TracedCommand) context.Context {
			c.Trusted = false
			return ctx
		}, false},
		{"not on ctx", func(_ context.Context, _ *cedarserver.TracedCommand) context.Context { return context.Background() }, false},
		{"ctx holds a different context", func(_ context.Context, _ *cedarserver.TracedCommand) context.Context {
			other := fixedTrace
			other.SpanID[0] ^= 0xff
			return rpctrace.ContextWithTraceContext(context.Background(), other)
		}, false},
		{"peer not listed", func(ctx context.Context, c *cedarserver.TracedCommand) context.Context {
			c.Negotiation = trustedNeg("stranger@elsewhere.org")
			return ctx
		}, false},
		{"follow-on", func(ctx context.Context, c *cedarserver.TracedCommand) context.Context {
			c.FollowOn, c.Sequence = true, 2
			return ctx
		}, false},
		{"untrusted under an ambient span", func(_ context.Context, c *cedarserver.TracedCommand) context.Context {
			c.Trusted = false
			return trace.ContextWithSpanContext(context.Background(), spanContext(ambientTrace))
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, tp := newRecorder(1)
			hook := CommandHook(tp, TrustedPeers("condor@pool.example.org"))
			ctx, cmd := trustedCmd("condor@pool.example.org")
			ctx = tc.mutate(ctx, &cmd)
			hctx, fin := hook(ctx, cmd)
			// The handler's ctx carries this span for forwarding, never the peer's.
			if fwd, ok := rpctrace.TraceContextFromContext(hctx); !ok || fwd == fixedTrace {
				t.Errorf("handler ctx forwards %+v (ok %v), want the command span", fwd, ok)
			}
			fin(cedarserver.TraceResult{Class: rpctrace.ErrorNone})
			spans := rec.Ended()
			if len(spans) != 1 {
				t.Fatalf("%d spans", len(spans))
			}
			s := spans[0]
			isParent := s.Parent().IsValid() && s.Parent().SpanID() == trace.SpanID(fixedTrace.SpanID)
			if isParent != tc.wantParent {
				t.Fatalf("parent = %v, want parent=%v", s.Parent(), tc.wantParent)
			}
			if tc.wantParent {
				wantAttr(t, s, "cedar.trace_context", "parent")
				return
			}
			wantAttr(t, s, "cedar.trace_context", "link")
			if s.Parent().IsValid() || s.SpanContext().TraceID() == trace.TraceID(fixedTrace.TraceID) ||
				s.SpanContext().TraceID() == trace.TraceID(ambientTrace.TraceID) {
				t.Errorf("an unparented command joined the peer's or the ambient trace")
			}
			if l := s.Links(); len(l) != 1 || l[0].SpanContext.SpanID() != trace.SpanID(fixedTrace.SpanID) {
				t.Errorf("links = %v", l)
			}
			if cmd.FollowOn {
				wantAttr(t, s, "cedar.follow_on", true)
				wantAttr(t, s, "cedar.sequence", 2)
			}
		})
	}
}

// TestCommandHookRatioZeroRecordsOnlyTrustedParents: at the default ratio an
// untrusted or follow-on command is not recorded, however its peer sampled.
func TestCommandHookRatioZeroRecordsOnlyTrustedParents(t *testing.T) {
	rec, tp := newRecorder(0)
	hook := CommandHook(tp, TrustedPeers("*"))
	ctx, cmd := trustedCmd("condor@pool.example.org")
	follow := cmd
	follow.FollowOn, follow.Sequence = true, 1
	untrusted := cmd
	untrusted.Trusted = false
	for _, c := range []cedarserver.TracedCommand{follow, untrusted} {
		if _, fin := hook(ctx, c); fin != nil {
			t.Errorf("an unrecorded command returned a finish function")
		}
	}
	_, fin := hook(ctx, cmd)
	fin(cedarserver.TraceResult{})
	if n := len(rec.Ended()); n != 1 {
		t.Fatalf("ratio 0 recorded %d spans, want only the trusted one", n)
	}
}

func TestCommandHookRawAndDenied(t *testing.T) {
	rec, tp := newRecorder(1)
	hook := CommandHook(tp)
	if hctx, fin := hook(context.Background(), cedarserver.TracedCommand{Command: commands.CCB_REVERSE_CONNECT, Raw: true}); hctx != nil || fin != nil {
		t.Error("a raw command got a span")
	}
	neg := trustedNeg("condor@pool.example.org")
	_, fin := hook(context.Background(), cedarserver.TracedCommand{Command: commands.CCB_REGISTER, Negotiation: neg})
	fin(cedarserver.TraceResult{Class: rpctrace.ErrorDenied})
	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("%d spans", len(spans))
	}
	s := spans[0]
	if s.Name() != "CCB_REGISTER" || s.SpanKind() != trace.SpanKindServer || s.Status().Code != codes.Error {
		t.Errorf("denied command span: %s %s %v", s.Name(), s.SpanKind(), s.Status())
	}
	if !s.StartTime().Equal(neg.HandshakeStart) {
		t.Errorf("span starts %v, want at the handshake %v", s.StartTime(), neg.HandshakeStart)
	}
	wantAttr(t, s, "cedar.outcome", "denied")
	wantAttr(t, s, "cedar.auth_method", "IDTOKENS")
	if _, ok := attrOf(s, "cedar.trace_context"); ok {
		t.Error("a command with no context reports one")
	}
	assertPrivate(t, spans, neg.User)
}

// TestRemoteLinksOnlyTheNextSpan: an untrusted context Remote put on ctx is
// a link on the first span started under it, which roots its own trace, and
// on nothing after it.
func TestRemoteLinksOnlyTheNextSpan(t *testing.T) {
	rec, tp := newRecorder(1)
	h := Hooks(tp)
	ctx := h.Remote(context.Background(), fixedTrace, false)
	rctx, fin := h.Request(ctx, ccbserver.TracedRequest{Op: ccbserver.OpInboundRelay})
	relayFin := h.Relay(rctx, ccbserver.TracedRelay{Op: ccbserver.OpInboundRelay})
	fin(ccbserver.RequestResult{})
	relayFin(ccbserver.RelayResult{})
	req, relay := spanByName(t, rec.Ended(), "ccb.inbound_relay"), spanByName(t, rec.Ended(), "ccb.relay")
	if req.Parent().IsValid() || len(req.Links()) != 1 || req.SpanKind() != trace.SpanKindServer {
		t.Errorf("inbound relay: parent %v, links %v, kind %s; want a server root linking the context", req.Parent(), req.Links(), req.SpanKind())
	}
	if len(relay.Links()) != 0 || relay.Parent().SpanID() != req.SpanContext().SpanID() {
		t.Errorf("relay: parent %v, links %v; want the request's child with no link", relay.Parent(), relay.Links())
	}

	// A link the command hook took is not taken again by the request under it.
	rec3, tp3 := newRecorder(1)
	h3 := Hooks(tp3, TrustedPeers("*"))
	cctx, cmd := trustedCmd("condor@pool.example.org")
	hctx, cfin := h3.Command(h3.Remote(cctx, ambientTrace, false), cmd)
	_, rfin := h3.Request(hctx, ccbserver.TracedRequest{Op: ccbserver.OpRequest})
	rfin(ccbserver.RequestResult{})
	cfin(cedarserver.TraceResult{})
	cmdSpan, reqSpan := spanByName(t, rec3.Ended(), "CCB_REQUEST"), spanByName(t, rec3.Ended(), "ccb.request")
	if len(cmdSpan.Links()) != 1 || cmdSpan.Links()[0].SpanContext.SpanID() != trace.SpanID(ambientTrace.SpanID) {
		t.Errorf("command span links %v, want the Remote context", cmdSpan.Links())
	}
	if len(reqSpan.Links()) != 0 || reqSpan.Parent().SpanID() != cmdSpan.SpanContext().SpanID() {
		t.Errorf("request span: parent %v, links %v; want the command's child with no link", reqSpan.Parent(), reqSpan.Links())
	}

	rec2, tp2 := newRecorder(0)
	h2 := Hooks(tp2)
	_, fin2 := h2.Request(h2.Remote(context.Background(), fixedTrace, true), ccbserver.TracedRequest{Op: ccbserver.OpInboundRelay})
	fin2(ccbserver.RequestResult{})
	got := rec2.Ended()
	if len(got) != 1 || got[0].Parent().SpanID() != trace.SpanID(fixedTrace.SpanID) {
		t.Fatalf("trusted Remote at ratio 0: %d spans, want one parented by the context", len(got))
	}
	if h.Remote(context.Background(), rpctrace.TraceContext{}, true) != context.Background() {
		t.Error("Remote with an invalid context changed ctx")
	}
}

func spanByName(t *testing.T, spans []sdktrace.ReadOnlySpan, name string) sdktrace.ReadOnlySpan {
	t.Helper()
	for _, s := range spans {
		if s.Name() == name {
			return s
		}
	}
	t.Fatalf("no %s span", name)
	return nil
}

// TestReverseConnectHook: parented only by a protected context that cedar
// put on ctx; the outcome tells a failed dial from a failed hello.
func TestReverseConnectHook(t *testing.T) {
	onCtx := rpctrace.ContextWithTraceContext(context.Background(), fixedTrace)
	cases := []struct {
		name        string
		ctx         context.Context
		req         ccb.TracedReverseConnect
		res         ccb.ReverseConnectResult
		wantParent  bool
		wantLink    bool
		wantOutcome string
	}{
		{"protected", onCtx, ccb.TracedReverseConnect{Trace: fixedTrace, TraceProtected: true},
			ccb.ReverseConnectResult{HelloWritten: true, Dial: time.Millisecond, Hello: time.Microsecond}, true, false, "ok"},
		{"unprotected", onCtx, ccb.TracedReverseConnect{Trace: fixedTrace, Proxied: true},
			ccb.ReverseConnectResult{Class: rpctrace.ErrorDial, Dial: time.Millisecond}, false, true, "dial_failed"},
		{"protected but not on ctx", context.Background(), ccb.TracedReverseConnect{Trace: fixedTrace, TraceProtected: true},
			ccb.ReverseConnectResult{Class: rpctrace.ErrorDial, Dial: time.Millisecond, Hello: time.Microsecond}, false, true, "hello_failed"},
		{"none", context.Background(), ccb.TracedReverseConnect{},
			ccb.ReverseConnectResult{HelloWritten: true}, false, false, "ok"},
		{"unprotected under an ambient span", trace.ContextWithSpanContext(onCtx, spanContext(ambientTrace)),
			ccb.TracedReverseConnect{Trace: fixedTrace}, ccb.ReverseConnectResult{HelloWritten: true}, false, true, "ok"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, tp := newRecorder(1)
			fin := ReverseConnectHook(tp)(tc.ctx, tc.req)
			fin(tc.res)
			spans := rec.Ended()
			if len(spans) != 1 {
				t.Fatalf("%d spans", len(spans))
			}
			s := spans[0]
			if got := s.Parent().SpanID() == trace.SpanID(fixedTrace.SpanID); got != tc.wantParent {
				t.Errorf("parented = %v, want %v", got, tc.wantParent)
			}
			if got := len(s.Links()) == 1; got != tc.wantLink {
				t.Errorf("linked = %v, want %v", got, tc.wantLink)
			}
			if !tc.wantParent && (s.SpanContext().TraceID() == trace.TraceID(fixedTrace.TraceID) || s.Parent().IsValid()) {
				t.Error("an unparented reverse connect joined the broker's or an ambient trace")
			}
			wantAttr(t, s, "ccb.outcome", tc.wantOutcome)
			wantAttr(t, s, "ccb.proxied", tc.req.Proxied)
			if (tc.wantOutcome != "ok") != (s.Status().Code == codes.Error) {
				t.Errorf("status %v for outcome %s", s.Status(), tc.wantOutcome)
			}
			assertPrivate(t, spans)
		})
	}
	// At ratio 0, a reverse connect with no protected parent is not recorded.
	rec, tp := newRecorder(0)
	if fin := ReverseConnectHook(tp)(onCtx, ccb.TracedReverseConnect{Trace: fixedTrace}); fin != nil {
		t.Error("an unprotected reverse connect was recorded at ratio 0")
	}
	if n := len(rec.Ended()); n != 0 {
		t.Errorf("%d spans", n)
	}
}

func TestInject(t *testing.T) {
	if _, ok := Inject(context.Background()); ok {
		t.Error("Inject found a context in an empty ctx")
	}
	ctx := trace.ContextWithRemoteSpanContext(context.Background(), spanContext(fixedTrace))
	if got, ok := Inject(ctx); !ok || got != fixedTrace {
		t.Errorf("Inject = %+v, %v; want %+v", got, ok, fixedTrace)
	}
}

// TestProviderHooksTrustConfiguredPeers: the daemon's provider applies
// Config.TrustedPeers (CCB_OTEL_TRUSTED_PEERS) to its command hook.
func TestProviderHooksTrustConfiguredPeers(t *testing.T) {
	for _, tc := range []struct {
		peers      []string
		wantParent bool
	}{{nil, false}, {[]string{"condor@pool.example.org"}, true}} {
		p, err := Start(context.Background(), Config{Endpoint: "http://127.0.0.1:1", TrustedPeers: tc.peers})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cmd := trustedCmd("condor@pool.example.org")
		hctx, _ := p.Hooks().Command(ctx, cmd)
		joined := trace.SpanContextFromContext(hctx).TraceID() == trace.TraceID(fixedTrace.TraceID)
		if joined != tc.wantParent {
			t.Errorf("TrustedPeers %q: joined the peer's trace = %v, want %v", tc.peers, joined, tc.wantParent)
		}
		sctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = p.Shutdown(sctx)
		cancel()
	}
}
