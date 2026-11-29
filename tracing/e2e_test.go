package tracing

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/cedar/stream"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// These tests run real rendezvous -- a Go client, the broker, and a Go or
// C++-shaped target, each with its own TracerProvider as separate processes
// would have -- into one span recorder, and check the trace they make.

var streamingVersion = fmt.Sprintf("$CondorVersion: %s 2026-06-21 BuildID: test $", ccb.StreamingMinVersion)

// secPolicy is how a test's sessions are protected.
type secPolicy int

const (
	plainSessions    secPolicy = iota // no authentication, no encryption
	encryptedOnly                     // encrypted, unauthenticated
	authenticOnly                     // authenticated, not encrypted
	authAndEncrypted                  // authenticated and encrypted: what cedar trusts
)

func (p secPolicy) String() string {
	return [...]string{"plain", "encrypted-only", "authenticated-only", "authenticated+encrypted"}[p]
}

// sec returns a fresh config for p with its own session cache, so the roles
// in one test do not share sessions.
func (p secPolicy) sec() *security.SecurityConfig {
	c := &security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{},
		Authentication: security.SecurityNever,
		Encryption:     security.SecurityNever,
		Integrity:      security.SecurityNever,
		RemoteVersion:  streamingVersion,
		SessionCache:   security.NewSessionCache(),
	}
	if p == authenticOnly || p == authAndEncrypted {
		// CLAIMTOBE, not FS: FS binds its marker to the connection's
		// endpoints, which a relay changes, so it cannot authenticate a
		// client to a target through the broker's splice.
		c.AuthMethods = []security.AuthMethod{security.AuthClaimToBe}
		c.Authentication = security.SecurityRequired
	}
	if p == encryptedOnly || p == authAndEncrypted {
		c.CryptoMethods = []security.CryptoMethod{security.CryptoAES}
		c.Encryption = security.SecurityRequired
		c.Integrity = security.SecurityRequired
	}
	return c
}

// world is the processes of one test, sharing a span recorder.
type world struct {
	rec      *tracetest.SpanRecorder
	clientTP *sdktrace.TracerProvider // samples everything: the client roots the trace
	brokerTP *sdktrace.TracerProvider
	targetTP *sdktrace.TracerProvider // ratio 0 unless a test says: records only inside a trusted trace
}

func newWorld(brokerRatio float64) *world { return newWorldRatios(brokerRatio, 0) }

func newWorldRatios(brokerRatio, targetRatio float64) *world {
	rec := tracetest.NewSpanRecorder()
	mk := func(s sdktrace.Sampler) *sdktrace.TracerProvider {
		return sdktrace.NewTracerProvider(sdktrace.WithSampler(s), sdktrace.WithSpanProcessor(rec))
	}
	return &world{
		rec:      rec,
		clientTP: mk(sdktrace.AlwaysSample()),
		brokerTP: mk(Sampler(brokerRatio)),
		targetTP: mk(Sampler(targetRatio)),
	}
}

func startBroker(t *testing.T, pol secPolicy, tr *ccbserver.Tracing) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ccbserver.New(ccbserver.Config{
		PublicAddress:  ln.Addr().String(),
		Security:       pol.sec(),
		RequestTimeout: 5 * time.Second,
		Tracing:        tr,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln.Addr().String()
}

// startGoTarget registers a Go daemon with the broker: cedar's ccb.Listener
// with ReverseConnectHook, serving a DC_NOP command server with CommandHook.
// It reports each InboundMeta the listener hands it.
func startGoTarget(t *testing.T, w *world, broker string, pol secPolicy, metas chan<- ccb.InboundMeta) string {
	t.Helper()
	srv := cedarserver.New(pol.sec())
	srv.TraceCommand = CommandHook(w.targetTP, TrustedPeers("*"))
	srv.Handle(commands.DC_NOP, func(_ context.Context, c *cedarserver.Conn) error {
		// Keep the connection until the client closes it (closing with
		// unread data loses the reply on macOS), then close, so a relay
		// carrying it ends.
		conn := c.Stream.GetConnection()
		go func() { _, _ = io.Copy(io.Discard, conn); _ = conn.Close() }()
		return cedarserver.KeepOpen()
	})
	lis := ccb.NewListener(ccb.ListenerConfig{
		BrokerAddr:          broker,
		Security:            pol.sec(),
		Name:                "go-target",
		HeartbeatInterval:   30 * time.Second,
		TraceReverseConnect: ReverseConnectHook(w.targetTP),
		Handler: func(conn net.Conn, meta ccb.InboundMeta) {
			if metas != nil {
				metas <- meta
			}
			_ = srv.ServeConn(context.Background(), conn)
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = lis.Run(ctx) }()
	return waitContact(t, lis.Contact)
}

func waitContact(t *testing.T, contact func() string) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c := contact(); c != "" {
			return c
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("target did not register in time")
	return ""
}

func loopbackReverseListener() (net.Listener, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	return ln, "<" + ln.Addr().String() + ">", nil
}

// clientResult is what the traced client saw.
type clientResult struct {
	traceID trace.TraceID
	spanID  trace.SpanID
	bytesTx uint64
	bytesRx uint64
	neg     *security.SecurityNegotiation
}

// runClient sends DC_NOP to the target behind contact through the broker,
// tracing it as the client process would: ClientCommandHook makes the span,
// Inject sends it in each handshake (to the broker, then to the target).
func runClient(t *testing.T, w *world, contact string, pol secPolicy, proxy bool) clientResult {
	t.Helper()
	sec := pol.sec()
	sec.Command = commands.DC_NOP
	sec.TraceContext = Inject
	cfg := &client.ClientConfig{
		Address:            "<10.9.8.7:0?ccbid=" + contact + ">",
		Security:           sec,
		Timeout:            8 * time.Second,
		CCBReverseListener: loopbackReverseListener,
		TraceCommand:       ClientCommandHook(w.clientTP),
	}
	if proxy {
		cfg.CCBReturnAddr = "<10.9.8.6:0?ccbid=" + contact + ">"
		cfg.CCBRequireStreaming = true
	}
	var got clientResult
	cmd := cfg.TraceCommand
	cfg.TraceCommand = func(ctx context.Context, c client.TracedCommand) (context.Context, func(client.TraceResult)) {
		ctx, fin := cmd(ctx, c)
		sc := trace.SpanContextFromContext(ctx)
		got.traceID, got.spanID = sc.TraceID(), sc.SpanID()
		return ctx, func(res client.TraceResult) {
			got.bytesTx, got.bytesRx = res.BytesSent, res.BytesReceived
			if fin != nil {
				fin(res)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := client.ConnectAndAuthenticateWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("client DC_NOP through the broker: %v", err)
	}
	got.neg = cl.GetSecurityNegotiation()
	_ = cl.Close()
	return got
}

// spansNamed returns the ended spans named name.
func spansNamed(w *world, name string) []sdktrace.ReadOnlySpan {
	var out []sdktrace.ReadOnlySpan
	for _, s := range w.rec.Ended() {
		if s.Name() == name {
			out = append(out, s)
		}
	}
	return out
}

// waitSpan waits for exactly one ended span named name (and fails on more).
func waitSpan(t *testing.T, w *world, name string) sdktrace.ReadOnlySpan {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := spansNamed(w, name)
		if len(got) > 1 {
			t.Fatalf("%d %s spans, want 1:\n%s", len(got), name, renderTree(w.rec.Ended()))
		}
		if len(got) == 1 {
			return got[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s span ended; have:\n%s", name, renderTree(w.rec.Ended()))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitSpanKind waits for exactly one ended span named name of kind k.
func waitSpanKind(t *testing.T, w *world, name string, k trace.SpanKind) sdktrace.ReadOnlySpan {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var got []sdktrace.ReadOnlySpan
		for _, s := range spansNamed(w, name) {
			if s.SpanKind() == k {
				got = append(got, s)
			}
		}
		if len(got) > 1 {
			t.Fatalf("%d %s [%s] spans, want 1:\n%s", len(got), name, k, renderTree(w.rec.Ended()))
		}
		if len(got) == 1 {
			return got[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s [%s] span ended; have:\n%s", name, k, renderTree(w.rec.Ended()))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func attrOf(s sdktrace.ReadOnlySpan, key string) (attribute.Value, bool) {
	for _, kv := range s.Attributes() {
		if string(kv.Key) == key {
			return kv.Value, true
		}
	}
	return attribute.Value{}, false
}

func wantAttr(t *testing.T, s sdktrace.ReadOnlySpan, key string, want any) {
	t.Helper()
	v, ok := attrOf(s, key)
	if !ok {
		t.Errorf("%s: no attribute %s", s.Name(), key)
		return
	}
	if got := v.AsInterface(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: %s = %v, want %v", s.Name(), key, got, want)
	}
}

func wantChild(t *testing.T, child, parent sdktrace.ReadOnlySpan) {
	t.Helper()
	if child.Parent().SpanID() != parent.SpanContext().SpanID() || child.SpanContext().TraceID() != parent.SpanContext().TraceID() {
		t.Errorf("%s is not a child of %s (parent %s, want %s)", child.Name(), parent.Name(),
			child.Parent().SpanID(), parent.SpanContext().SpanID())
	}
}

// renderTree draws the recorded spans as trees, for failure messages.
func renderTree(spans []sdktrace.ReadOnlySpan) string {
	byParent := map[trace.SpanID][]sdktrace.ReadOnlySpan{}
	have := map[trace.SpanID]bool{}
	for _, s := range spans {
		have[s.SpanContext().SpanID()] = true
	}
	var roots []sdktrace.ReadOnlySpan
	for _, s := range spans {
		if p := s.Parent(); p.IsValid() && have[p.SpanID()] {
			byParent[p.SpanID()] = append(byParent[p.SpanID()], s)
		} else {
			roots = append(roots, s)
		}
	}
	var b strings.Builder
	var walk func(s sdktrace.ReadOnlySpan, depth int)
	walk = func(s sdktrace.ReadOnlySpan, depth int) {
		fmt.Fprintf(&b, "%s%s [%s]", strings.Repeat("  ", depth), s.Name(), s.SpanKind())
		if s.Parent().IsRemote() {
			b.WriteString(" (remote parent)")
		}
		if n := len(s.Links()); n > 0 {
			fmt.Fprintf(&b, " (%d link)", n)
		}
		b.WriteString("\n")
		kids := byParent[s.SpanContext().SpanID()]
		sort.Slice(kids, func(i, j int) bool { return kids[i].StartTime().Before(kids[j].StartTime()) })
		for _, k := range kids {
			walk(k, depth+1)
		}
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].StartTime().Before(roots[j].StartTime()) })
	for _, r := range roots {
		walk(r, 0)
	}
	return b.String()
}

// TestBrokeredStandardConnectionIsOneTrace: a Go client's
// DC_NOP reaches a Go target through the broker, all sessions authenticated
// and encrypted, and the client's span roots one trace holding the broker's
// command and request spans, the target's reverse connect (parented by the
// broker's request through CCBTraceParent) and the target's command span
// (parented by the client through the end-to-end handshake). The broker and
// the target sample nothing of their own (ratio 0), so every span recorded is
// there because the trace reached it.
func TestBrokeredStandardConnectionIsOneTrace(t *testing.T) {
	w := newWorld(0)
	broker := startBroker(t, authAndEncrypted, Hooks(w.brokerTP, TrustedPeers("*")))
	metas := make(chan ccb.InboundMeta, 1)
	contact := startGoTarget(t, w, broker, authAndEncrypted, metas)

	cl := runClient(t, w, contact, authAndEncrypted, false)

	root := waitSpanKind(t, w, "DC_NOP", trace.SpanKindClient)
	cmd := waitSpan(t, w, "CCB_REQUEST")
	req := waitSpan(t, w, "ccb.request")
	rc := waitSpan(t, w, "ccb.reverse_connect")
	target := waitSpanKind(t, w, "DC_NOP", trace.SpanKindServer)
	t.Logf("span tree:\n%s", renderTree(w.rec.Ended()))

	if root.SpanContext().SpanID() != cl.spanID {
		t.Fatalf("the client span is not the one the client hook started")
	}
	for _, s := range w.rec.Ended() {
		if s.SpanContext().TraceID() != cl.traceID {
			t.Errorf("%s [%s] is in trace %s, not the client's %s", s.Name(), s.SpanKind(), s.SpanContext().TraceID(), cl.traceID)
		}
	}
	wantChild(t, cmd, root)
	wantChild(t, req, cmd)
	wantChild(t, rc, req)
	wantChild(t, target, root)
	if cmd.SpanKind() != trace.SpanKindServer || req.SpanKind() != trace.SpanKindInternal || rc.SpanKind() != trace.SpanKindClient {
		t.Errorf("kinds: CCB_REQUEST %s, ccb.request %s, ccb.reverse_connect %s; want server, internal, client",
			cmd.SpanKind(), req.SpanKind(), rc.SpanKind())
	}
	wantAttr(t, cmd, "cedar.trace_context", "parent")
	wantAttr(t, cmd, "cedar.authenticated", true)
	wantAttr(t, cmd, "cedar.encrypted", true)
	wantAttr(t, cmd, "cedar.auth_method", "CLAIMTOBE")
	wantAttr(t, cmd, "cedar.outcome", "ok")
	wantAttr(t, req, "ccb.outcome", "ok")
	wantAttr(t, req, "ccb.mode", "standard")
	wantAttr(t, rc, "ccb.trace_context", "parent")
	wantAttr(t, rc, "ccb.outcome", "ok")
	wantAttr(t, rc, "ccb.proxied", false)
	wantAttr(t, target, "cedar.trace_context", "parent")
	wantAttr(t, root, "cedar.route", "ccb")
	wantAttr(t, root, "ccb.dial.mode", "standard")

	// The target saw the broker's request span, not the client's: the broker
	// forwards its own context, never the one it received.
	meta := <-metas
	if !meta.TraceProtected || meta.Trace.SpanID != [8]byte(req.SpanContext().SpanID()) {
		t.Errorf("target got CCBTraceParent span %x (protected %v), want the broker's ccb.request %s",
			meta.Trace.SpanID, meta.TraceProtected, req.SpanContext().SpanID())
	}
	assertPrivate(t, w.rec.Ended(), secretsOf(cl.neg)...)
}

// TestBrokeredProxyConnectionIsOneTrace is the same through the broker's
// relay: the relay span is the request's child, and its byte counts are the
// bytes the client's own stream sent and received through it.
func TestBrokeredProxyConnectionIsOneTrace(t *testing.T) {
	w := newWorld(0)
	broker := startBroker(t, authAndEncrypted, Hooks(w.brokerTP, TrustedPeers("*")))
	contact := startGoTarget(t, w, broker, authAndEncrypted, nil)

	start := time.Now()
	cl := runClient(t, w, contact, authAndEncrypted, true)

	cmd := waitSpan(t, w, "CCB_REQUEST")
	req := waitSpan(t, w, "ccb.request")
	rc := waitSpan(t, w, "ccb.reverse_connect")
	relay := waitSpan(t, w, "ccb.relay")
	elapsed := time.Since(start)
	t.Logf("span tree:\n%s", renderTree(w.rec.Ended()))

	if cmd.Parent().SpanID() != cl.spanID {
		t.Errorf("CCB_REQUEST is not the client span's child")
	}
	wantChild(t, req, cmd)
	wantChild(t, rc, req)
	wantChild(t, relay, req)
	wantAttr(t, req, "ccb.mode", "proxy")
	wantAttr(t, rc, "ccb.proxied", true)
	wantAttr(t, rc, "ccb.trace_context", "parent")
	wantAttr(t, relay, "ccb.outcome", "ok")
	// The command ended at the reply (FinishTrace), not when the relay did.
	wantAttr(t, cmd, "cedar.finished_early", true)
	if cmd.EndTime().After(relay.EndTime()) {
		t.Errorf("CCB_REQUEST ended after its relay; it should end at the reply")
	}
	// The relay carried exactly the client's end-to-end session.
	wantAttr(t, relay, "ccb.relay.bytes_to_target", int64(cl.bytesTx))
	wantAttr(t, relay, "ccb.relay.bytes_to_requester", int64(cl.bytesRx))
	if cl.bytesTx == 0 || cl.bytesRx == 0 {
		t.Errorf("client counted %d bytes out, %d in; the handshake should be in both", cl.bytesTx, cl.bytesRx)
	}
	if d := relay.EndTime().Sub(relay.StartTime()); d <= 0 || d > elapsed {
		t.Errorf("relay span lasted %v, want within (0, %v]", d, elapsed)
	}
	assertPrivate(t, w.rec.Ended(), secretsOf(cl.neg)...)
}

// TestUntracedBrokerLeavesTargetLegUnparented is what a C++ broker, which
// builds a fresh forwarded ad and so drops CCBTraceParent, does to the trace:
// the target's reverse connect is not parented (and at ratio 0 not recorded),
// but the target's command span still joins the client's trace through the
// end-to-end handshake.
func TestUntracedBrokerLeavesTargetLegUnparented(t *testing.T) {
	w := newWorld(0)
	broker := startBroker(t, authAndEncrypted, nil) // forwards no CCBTraceParent, like ccb_server.cpp
	metas := make(chan ccb.InboundMeta, 1)
	contact := startGoTarget(t, w, broker, authAndEncrypted, metas)

	cl := runClient(t, w, contact, authAndEncrypted, false)
	if meta := <-metas; meta.Trace.IsValid() {
		t.Fatalf("an untraced broker forwarded a trace context: %+v", meta.Trace)
	}
	target := waitSpanKind(t, w, "DC_NOP", trace.SpanKindServer)
	if target.Parent().SpanID() != cl.spanID || target.SpanContext().TraceID() != cl.traceID {
		t.Errorf("the target's command span is not the client's child")
	}
	if got := spansNamed(w, "ccb.reverse_connect"); len(got) != 0 {
		t.Errorf("reverse connect recorded with no forwarded context at ratio 0:\n%s", renderTree(w.rec.Ended()))
	}
}

// fixedTrace is the context a test client sends: sampled, so only the trust
// rule can keep it from being a parent.
var fixedTrace = rpctrace.TraceContext{
	TraceID: [16]byte{0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36},
	SpanID:  [8]byte{0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7},
	Flags:   0x01,
}

// TestBrokerHonoursContextOnlyFromAuthenticatedEncryptedTrustedPeers sends a
// sampled context with a CCB_REQUEST under each session policy and trust
// list. Only an authenticated, encrypted session from a listed peer makes the
// broker's command span its child; every other context is a link on a trace
// the broker roots itself (at ratio 1 here, so it is recorded).
func TestBrokerHonoursContextOnlyFromAuthenticatedEncryptedTrustedPeers(t *testing.T) {
	cases := []struct {
		pol        secPolicy
		trust      []string
		wantParent bool
	}{
		{plainSessions, []string{"*"}, false},
		{encryptedOnly, []string{"*"}, false},
		{authenticOnly, []string{"*"}, false},
		{authAndEncrypted, nil, false},
		{authAndEncrypted, []string{"nobody@example.org", "*@example.org"}, false},
		{authAndEncrypted, []string{"*"}, true},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s/trust=%v", tc.pol, tc.trust), func(t *testing.T) {
			w := newWorld(1)
			broker := startBroker(t, tc.pol, Hooks(w.brokerTP, TrustedPeers(tc.trust...)))
			sec := tc.pol.sec()
			sec.TraceContext = func(context.Context) (rpctrace.TraceContext, bool) { return fixedTrace, true }
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			// No target is registered under 4242: the request fails at
			// lookup, after the command span made its decision.
			_, err := ccb.Dial(ctx, []addresses.CCBContact{{BrokerAddr: broker, CCBID: "4242", Raw: broker + "#4242"}},
				ccb.DialOptions{Security: sec, ReverseListener: loopbackReverseListener, Timeout: 6 * time.Second})
			if err == nil {
				t.Fatal("a request for an unregistered ccbid succeeded")
			}
			cmd := waitSpan(t, w, "CCB_REQUEST")
			req := waitSpan(t, w, "ccb.request")
			wantChild(t, req, cmd)
			wantAttr(t, req, "ccb.outcome", "no_target")
			parent := cmd.Parent()
			if tc.wantParent {
				wantAttr(t, cmd, "cedar.trace_context", "parent")
				if parent.TraceID() != trace.TraceID(fixedTrace.TraceID) || parent.SpanID() != trace.SpanID(fixedTrace.SpanID) || !parent.IsRemote() {
					t.Errorf("CCB_REQUEST parent = %v, want the client's context", parent)
				}
				if len(cmd.Links()) != 0 {
					t.Errorf("a parented span also links: %v", cmd.Links())
				}
				return
			}
			wantAttr(t, cmd, "cedar.trace_context", "link")
			if parent.IsValid() {
				t.Errorf("an untrusted context became the parent: %v", parent)
			}
			if cmd.SpanContext().TraceID() == trace.TraceID(fixedTrace.TraceID) {
				t.Errorf("the broker joined the untrusted trace instead of rooting its own")
			}
			if l := cmd.Links(); len(l) != 1 || l[0].SpanContext.SpanID() != trace.SpanID(fixedTrace.SpanID) {
				t.Errorf("links = %v, want one to the client's context", l)
			}
		})
	}
}

// TestUntrustedClientContextReachesTargetOnlyAsTheBrokersTrace: when the
// client is not trusted the broker roots its own trace, and that, not the
// client's context, is what it forwards. Over an unencrypted registration
// the target only links to it.
func TestUntrustedClientContextReachesTargetOnlyAsTheBrokersTrace(t *testing.T) {
	w := newWorldRatios(1, 1) // the target roots its link-only span at ratio 1, so it is recorded
	broker := startBroker(t, plainSessions, Hooks(w.brokerTP, TrustedPeers("*")))
	metas := make(chan ccb.InboundMeta, 1)
	contact := startGoTarget(t, w, broker, plainSessions, metas)
	cl := runClient(t, w, contact, plainSessions, false)

	req := waitSpan(t, w, "ccb.request")
	rc := waitSpan(t, w, "ccb.reverse_connect")
	meta := <-metas
	if meta.Trace.TraceID == [16]byte(cl.traceID) {
		t.Fatal("the broker forwarded the untrusted client's trace to the target")
	}
	if meta.Trace.SpanID != [8]byte(req.SpanContext().SpanID()) || meta.TraceProtected {
		t.Errorf("forwarded %x (protected %v), want the broker's own span over an unprotected registration", meta.Trace.SpanID, meta.TraceProtected)
	}
	wantAttr(t, rc, "ccb.trace_context", "link")
	if rc.Parent().IsValid() || len(rc.Links()) != 1 || rc.Links()[0].SpanContext.SpanID() != req.SpanContext().SpanID() {
		t.Errorf("reverse connect parent %v links %v; want no parent and a link to the broker's request", rc.Parent(), rc.Links())
	}
}

// cppShapedTarget registers with the broker the way HTCondor's C++
// CCBListener does and serves forwarded requests the way HandleCCBRequest and
// DoReversedCCBConnect do (ccb_listener.cpp:440-566): it dispatches on Command,
// looks up MyAddress, ClaimId and RequestID by name and ignores everything
// else, builds its hello and its result report from scratch, and echoes four
// bytes on the reverse connection. Each forwarded ad is sent on ads, and the
// registration's cookie on cookie.
func cppShapedTarget(t *testing.T, broker string, pol secPolicy, ads chan<- map[string]string) (contact, cookie string) {
	t.Helper()
	sec := pol.sec()
	sec.Command = ccb.CommandRegister
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cl, err := client.ConnectAndAuthenticate(ctx, broker, sec)
	if err != nil {
		t.Fatalf("C++-shaped target registering: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	reg := cl.GetStream()
	if err := ccb.WriteControlAd(ctx, reg, ccb.NewAd(map[string]any{
		ccb.AttrCommand: ccb.CommandRegister,
		ccb.AttrName:    "cpp-target-secret-name",
	})); err != nil {
		t.Fatal(err)
	}
	reply, err := ccb.ReadControlAd(ctx, reg)
	if err != nil {
		t.Fatal(err)
	}
	contact, cookie = ccb.AdString(reply, ccb.AttrCCBID), ccb.AdString(reply, ccb.AttrClaimID)
	var mu sync.Mutex // the C++ listener writes its results one at a time
	go func() {
		for {
			ad, err := ccb.ReadControlAd(ctx, reg)
			if err != nil {
				return
			}
			if v, _ := ccb.AdInt(ad, ccb.AttrCommand); int(v) != ccb.CommandRequest {
				continue // heartbeat or anything else: not a request
			}
			seen := map[string]string{}
			for _, name := range ad.GetAttributes() {
				if e, ok := ad.Lookup(name); ok {
					seen[name] = e.String()
				}
			}
			ads <- seen
			myAddr := ccb.AdString(ad, ccb.AttrMyAddress)
			claim := ccb.AdString(ad, ccb.AttrClaimID)
			reqID := ccb.AdString(ad, ccb.AttrRequestID)
			if myAddr == "" || claim == "" || reqID == "" {
				t.Errorf("C++ target would EXCEPT: forwarded request missing MyAddress/ClaimId/RequestID: %v", seen)
				return
			}
			ok := cppReverseConnect(ctx, myAddr, claim, reqID)
			mu.Lock()
			_ = ccb.WriteControlAd(ctx, reg, ccb.NewAd(map[string]any{
				ccb.AttrResult:    ok,
				ccb.AttrRequestID: reqID,
				ccb.AttrClaimID:   claim,
			}))
			mu.Unlock()
		}
	}()
	return contact, cookie
}

func cppReverseConnect(ctx context.Context, myAddr, claim, reqID string) bool {
	info, err := addresses.ParseSinful(myAddr)
	if err != nil {
		return false
	}
	conn, err := net.Dial("tcp", net.JoinHostPort(info.Host, info.Port))
	if err != nil {
		return false
	}
	st := stream.NewStream(conn)
	if err := ccb.WriteReverseConnect(ctx, st, claim, reqID, myAddr); err != nil {
		_ = conn.Close()
		return false
	}
	go func() {
		defer conn.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err == nil {
			_, _ = conn.Write(buf)
		}
	}()
	return true
}

// TestCppShapedTargetIgnoresTraceParent: a traced Go broker forwards
// CCBTraceParent to a target that reads only the attributes C++ reads, and
// the rendezvous works as before; the attribute is the only addition to the
// ad. Every span the broker recorded is checked for the request's connect id,
// the registration cookie, the target's name, the session's key and id, the
// peer's identity and addresses.
func TestCppShapedTargetIgnoresTraceParent(t *testing.T) {
	for _, traced := range []bool{false, true} {
		t.Run(fmt.Sprintf("traced=%v", traced), func(t *testing.T) {
			w := newWorld(1)
			var hooks *ccbserver.Tracing
			if traced {
				hooks = Hooks(w.brokerTP, TrustedPeers("*"))
			}
			broker := startBroker(t, authAndEncrypted, hooks)
			ads := make(chan map[string]string, 1)
			contact, cookie := cppShapedTarget(t, broker, authAndEncrypted, ads)

			sec := authAndEncrypted.sec()
			sec.TraceContext = Inject
			ctx, span := w.clientTP.Tracer("test").Start(context.Background(), "client")
			ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			broker2, id, _ := addresses.SplitCCBContact(contact)
			conn, err := ccb.Dial(ctx, []addresses.CCBContact{{BrokerAddr: broker2, CCBID: id, Raw: contact}},
				ccb.DialOptions{Security: sec, ReverseListener: loopbackReverseListener, Timeout: 6 * time.Second})
			if err != nil {
				t.Fatalf("Dial through a traced broker to a C++-shaped target: %v", err)
			}
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("echo through the C++-shaped target: %q, %v", buf, err)
			}
			_ = conn.Close()
			span.End()

			ad := <-ads
			names := make([]string, 0, len(ad))
			for n := range ad {
				names = append(names, n)
			}
			sort.Strings(names)
			want := "ClaimId Command MyAddress Name RequestID"
			if traced {
				want = "CCBTraceParent " + want
			}
			if got := strings.Join(names, " "); !strings.EqualFold(got, want) {
				t.Errorf("forwarded ad attributes = %s, want %s", got, want)
			}
			if traced {
				tp, ok := rpctrace.ParseTraceParent(strings.Trim(ad["CCBTraceParent"], `"`))
				req := waitSpan(t, w, "ccb.request")
				if !ok || tp.SpanID != [8]byte(req.SpanContext().SpanID()) {
					t.Errorf("CCBTraceParent = %s, want the broker's ccb.request span %s", ad["CCBTraceParent"], req.SpanContext().SpanID())
				}
				wantAttr(t, req, "ccb.outcome", "ok")
			}
			secrets := []string{strings.Trim(ad["ClaimId"], `"`), cookie, "cpp-target-secret-name"}
			assertPrivate(t, w.rec.Ended(), secrets...)
		})
	}
}

// secretsOf is what a session's negotiation holds that no span may carry.
func secretsOf(neg *security.SecurityNegotiation) []string {
	if neg == nil {
		return nil
	}
	var out []string
	if k := neg.GetSharedSecret(); len(k) > 0 {
		out = append(out, string(k), hex.EncodeToString(k), base64.StdEncoding.EncodeToString(k))
	}
	return append(out, neg.SessionId, neg.User)
}

// allowedSpanAttrs is every attribute key a span from this package may carry.
// A key not listed fails assertPrivate: anything new must be added here on
// purpose, after deciding it is not something a span must never carry.
var allowedSpanAttrs = map[string]bool{
	"rpc.system": true, "rpc.method": true,
	"cedar.command": true, "cedar.trace_context": true, "cedar.follow_on": true, "cedar.sequence": true,
	"cedar.authenticated": true, "cedar.encrypted": true, "cedar.session_resumed": true, "cedar.auth_method": true,
	"cedar.handshake_ms": true, "cedar.outcome": true, "cedar.bytes_sent": true, "cedar.bytes_received": true,
	"cedar.kept_open": true, "cedar.keep_alive": true, "cedar.finished_early": true,
	"cedar.route": true, "cedar.dial_ms": true, "cedar.attempts": true,
	"ccb.dial.mode": true, "ccb.dial.brokers_tried": true, "ccb.dial.broker_dial_ms": true,
	"ccb.dial.broker_reply_ms": true, "ccb.dial.accept_wait_ms": true,
	"ccb.outcome": true, "ccb.mode": true, "ccb.ccbid": true, "ccb.route_hops": true, "ccb.carrier_hop": true,
	"ccb.target.carrier": true, "ccb.target.age_s": true, "ccb.target.idle_s": true, "ccb.target.pending": true,
	"ccb.await_ms": true, "ccb.transport": true, "ccb.dial_ms": true,
	"ccb.relay.bytes_to_target": true, "ccb.relay.bytes_to_requester": true, "ccb.relay.no_half_close": true,
	"ccb.reconnect": true, "ccb.tunnel_wait_ms": true,
	"ccb.proxied": true, "ccb.trace_context": true, "ccb.hello_ms": true,
}

// assertPrivate checks every span against the list of what never goes into
// one: only allowed attribute keys; and no attribute value,
// span name, status or event carrying an address, a peer identity, or any of
// secrets (connect ids, cookies, session keys and ids, names).
func assertPrivate(t *testing.T, spans []sdktrace.ReadOnlySpan, secrets ...string) {
	t.Helper()
	forbidden := []string{"127.0.0.1", "10.9.8.", "@"}
	for _, s := range secrets {
		if len(s) >= 4 {
			forbidden = append(forbidden, s)
		}
	}
	if len(spans) == 0 {
		t.Fatal("no spans to check")
	}
	for _, s := range spans {
		texts := []string{s.Name(), s.Status().Description}
		for _, kv := range s.Attributes() {
			if !allowedSpanAttrs[string(kv.Key)] {
				t.Errorf("%s carries attribute %s, which is not on the allowed list", s.Name(), kv.Key)
			}
			texts = append(texts, kv.Value.String())
		}
		for _, e := range s.Events() {
			texts = append(texts, e.Name)
			for _, kv := range e.Attributes {
				texts = append(texts, kv.Value.String())
			}
		}
		for _, txt := range texts {
			for _, f := range forbidden {
				if strings.Contains(txt, f) {
					t.Errorf("%s carries %q, which contains a value that must never be in a span", s.Name(), txt)
				}
			}
		}
	}
}

// startBrokerConfig starts a broker from cfg, filling in its listener and
// address, and returns it.
func startBrokerConfig(t *testing.T, cfg ccbserver.Config) (*ccbserver.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.PublicAddress = ln.Addr().String()
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 5 * time.Second
	}
	srv, err := ccbserver.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return srv, ln.Addr().String()
}

// childOf returns the one span in spans named name whose parent is p.
func childOf(t *testing.T, w *world, name string, p sdktrace.ReadOnlySpan) sdktrace.ReadOnlySpan {
	t.Helper()
	var got []sdktrace.ReadOnlySpan
	for _, s := range spansNamed(w, name) {
		if s.Parent().SpanID() == p.SpanContext().SpanID() {
			got = append(got, s)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d %s spans under %s, want 1:\n%s", len(got), name, p.Name(), renderTree(w.rec.Ended()))
	}
	return got[0]
}

// waitSpans waits until n spans named name have ended.
func waitSpans(t *testing.T, w *world, name string, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(spansNamed(w, name)) < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d %s spans ended, want %d:\n%s", len(spansNamed(w, name)), name, n, renderTree(w.rec.Ended()))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestInboundTunnelHopIsParentedAcrossBrokers runs the client through a
// recursive inbound tunnel: outside broker -> inside broker -> Go target. The
// outside broker forwards its request span down the inside broker's upstream
// registration; the inside broker's reverse connect and its inbound relay hop
// are that span's children, and the target's reverse connect is the inbound
// relay's. Everything is one trace, recorded at ratio 0 everywhere but the
// client.
func TestInboundTunnelHopIsParentedAcrossBrokers(t *testing.T) {
	w := newWorld(0)
	_, outside := startBrokerConfig(t, ccbserver.Config{
		Security: authAndEncrypted.sec(),
		Tracing:  Hooks(w.brokerTP, TrustedPeers("*")),
	})
	inside, insideAddr := startBrokerConfig(t, ccbserver.Config{
		Security: authAndEncrypted.sec(),
		Tracing:  Hooks(w.brokerTP, TrustedPeers("*")),
		Upstream: &ccbserver.UpstreamConfig{
			BrokerAddr:        outside,
			Security:          authAndEncrypted.sec(),
			HeartbeatInterval: 30 * time.Second,
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := inside.WaitTunnelReady(ctx); err != nil {
		t.Fatalf("inside broker never registered upstream: %v", err)
	}
	contact := startGoTarget(t, w, insideAddr, authAndEncrypted, nil)
	if strings.Count(contact, "#") < 2 {
		t.Fatalf("target contact %q is not nested", contact)
	}

	cl := runClient(t, w, contact, authAndEncrypted, false)
	waitSpans(t, w, "ccb.relay", 2)
	t.Logf("span tree:\n%s", renderTree(w.rec.Ended()))

	for _, s := range w.rec.Ended() {
		if s.SpanContext().TraceID() != cl.traceID {
			t.Errorf("%s [%s] is outside the client's trace", s.Name(), s.SpanKind())
		}
	}
	root := waitSpanKind(t, w, "DC_NOP", trace.SpanKindClient)
	outerCmd := childOf(t, w, "CCB_REQUEST", root)
	outerReq := childOf(t, w, "ccb.request", outerCmd)
	wantAttr(t, outerReq, "ccb.mode", "proxy")
	wantAttr(t, outerReq, "ccb.route_hops", 1)
	insideRC := childOf(t, w, "ccb.reverse_connect", outerReq)
	wantAttr(t, insideRC, "ccb.trace_context", "parent")
	wantAttr(t, insideRC, "ccb.proxied", true)
	hop := childOf(t, w, "ccb.inbound_relay", outerReq)
	if hop.SpanKind() != trace.SpanKindServer || !hop.Parent().IsRemote() {
		t.Errorf("inbound relay is %s with parent remote=%v, want a server span with a remote parent", hop.SpanKind(), hop.Parent().IsRemote())
	}
	wantAttr(t, hop, "ccb.outcome", "ok")
	targetRC := childOf(t, w, "ccb.reverse_connect", hop)
	wantAttr(t, targetRC, "ccb.trace_context", "parent")
	childOf(t, w, "ccb.relay", hop)
	childOf(t, w, "ccb.relay", outerReq)
	target := waitSpanKind(t, w, "DC_NOP", trace.SpanKindServer)
	wantChild(t, target, root)
	assertPrivate(t, w.rec.Ended(), secretsOf(cl.neg)...)
}

// TestOutboundNextHopIsTheProxyConnectsChild sends CCB_PROXY_CONNECT through
// an inside broker that forwards it to an exit broker. The inside broker's
// ccb.proxy_connect span rides the next-hop handshake (Tracing.Inject on the
// next-hop security config), so the exit broker's command span is its child.
func TestOutboundNextHopIsTheProxyConnectsChild(t *testing.T) {
	ip := nonLoopbackIPv4(t)
	tgt := startDialTarget(t, ip)
	w := newWorld(0)
	_, exit := startBrokerConfig(t, ccbserver.Config{
		Security:                authAndEncrypted.sec(),
		Tracing:                 Hooks(w.brokerTP, TrustedPeers("*")),
		OutboundProxy:           true,
		OutboundTargetAllowlist: []string{ip + "/32"},
	})
	nextHop := authAndEncrypted.sec()
	_, entry := startBrokerConfig(t, ccbserver.Config{
		Security:                authAndEncrypted.sec(),
		Tracing:                 Hooks(w.brokerTP, TrustedPeers("*")),
		OutboundProxy:           true,
		OutboundNextHop:         exit,
		OutboundNextHopSecurity: nextHop,
	})
	if nextHop.TraceContext != nil {
		t.Error("New changed the caller's next-hop security config")
	}

	sec := authAndEncrypted.sec()
	sec.TraceContext = Inject
	ctx, root := w.clientTP.Tracer("test").Start(context.Background(), "client")
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := ccb.OutboundConnect(ctx, entry, "<"+tgt+">", ccb.OutboundOptions{Security: sec, Name: "trace-test", Timeout: 8 * time.Second})
	if err != nil {
		t.Fatalf("OutboundConnect through two brokers: %v", err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo through the chain: %q, %v", buf, err)
	}
	_ = conn.Close()
	root.End()
	waitSpans(t, w, "ccb.relay", 2)
	t.Logf("span tree:\n%s", renderTree(w.rec.Ended()))

	rootSpan := waitSpan(t, w, "client")
	entryCmd := childOf(t, w, "CCB_PROXY_CONNECT", rootSpan)
	entryPC := childOf(t, w, "ccb.proxy_connect", entryCmd)
	wantAttr(t, entryPC, "ccb.transport", "next_hop")
	exitCmd := childOf(t, w, "CCB_PROXY_CONNECT", entryPC)
	wantAttr(t, exitCmd, "cedar.trace_context", "parent")
	// Both commands end when the relay starts, not when it closes.
	wantAttr(t, entryCmd, "cedar.finished_early", true)
	wantAttr(t, exitCmd, "cedar.finished_early", true)
	exitPC := childOf(t, w, "ccb.proxy_connect", exitCmd)
	wantAttr(t, exitPC, "ccb.transport", "direct")
	childOf(t, w, "ccb.relay", entryPC)
	relay := childOf(t, w, "ccb.relay", exitPC)
	wantAttr(t, relay, "ccb.relay.bytes_to_target", 4)
	wantAttr(t, relay, "ccb.relay.bytes_to_requester", 4)
	assertPrivate(t, w.rec.Ended(), ip, tgt)
}

// startDialTarget is a TCP echo of four bytes on ip, for the exit broker to
// dial. The outbound proxy refuses loopback targets.
func startDialTarget(t *testing.T, ip string) string {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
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
			go func() {
				defer c.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(c, buf); err == nil {
					_, _ = c.Write(buf)
					_, _ = io.Copy(io.Discard, c)
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// nonLoopbackIPv4 is a routable address of this host, or skips the test.
func nonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("cannot list interfaces: %v", err)
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip := ipnet.IP.To4(); ip != nil && ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				return ip.String()
			}
		}
	}
	t.Skip("no non-loopback IPv4 address for an outbound-proxy target")
	return ""
}

// TestCommandOnForwardedConnectionLinksTheUpstreamHop takes the other path
// through an inside broker: a client reaches the inside broker itself by its
// tunnel contact (<outside>#<inside>), so the outside broker forwards the
// connection down the inside broker's registration with no route, and the
// inside broker serves it as its own (ServeConn) under the outside broker's
// forwarded context. The client then sends a CCB_REQUEST on it whose
// handshake carries the client's own context: that per-command context is the
// parent, and the outside broker's span only a link. The request span under
// the command is its child and does not link again.
func TestCommandOnForwardedConnectionLinksTheUpstreamHop(t *testing.T) {
	w := newWorld(0)
	_, outside := startBrokerConfig(t, ccbserver.Config{
		Security: authAndEncrypted.sec(),
		Tracing:  Hooks(w.brokerTP, TrustedPeers("*")),
	})
	inside, _ := startBrokerConfig(t, ccbserver.Config{
		Security: authAndEncrypted.sec(),
		Tracing:  Hooks(w.brokerTP, TrustedPeers("*")),
		Upstream: &ccbserver.UpstreamConfig{
			BrokerAddr:        outside,
			Security:          authAndEncrypted.sec(),
			HeartbeatInterval: 30 * time.Second,
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := inside.WaitTunnelReady(ctx); err != nil {
		t.Fatalf("inside broker never registered upstream: %v", err)
	}
	tunnel := inside.TunnelContact()
	broker, insideID, _ := addresses.SplitCCBContact(tunnel)

	rctx, root := w.clientTP.Tracer("test").Start(ctx, "client")
	sec := authAndEncrypted.sec()
	sec.TraceContext = Inject
	conn, err := ccb.Dial(rctx, []addresses.CCBContact{{BrokerAddr: broker, CCBID: insideID, Raw: tunnel}},
		ccb.DialOptions{Security: sec, ReverseListener: loopbackReverseListener, Timeout: 8 * time.Second})
	if err != nil {
		t.Fatalf("Dial the inside broker by its tunnel contact: %v", err)
	}
	defer conn.Close()
	// A CCB_REQUEST to the inside broker itself, for a ccbid nothing holds.
	st := stream.NewStream(conn)
	st.SetPeerAddr(tunnel)
	cfg := authAndEncrypted.sec()
	cfg.Command = ccb.CommandRequest
	cfg.TraceContext = Inject
	if _, err := security.NewAuthenticator(cfg, st).ClientHandshake(rctx); err != nil {
		t.Fatalf("handshake with the inside broker over the forwarded connection: %v", err)
	}
	if err := ccb.WriteControlAd(rctx, st, ccb.NewAd(map[string]any{
		ccb.AttrCCBID: "424242", ccb.AttrClaimID: "nested-claim-secret", ccb.AttrMyAddress: "<127.0.0.1:9>",
	})); err != nil {
		t.Fatal(err)
	}
	_, _ = ccb.ReadControlAd(rctx, st)
	root.End()
	waitSpans(t, w, "CCB_REQUEST", 2)
	waitSpans(t, w, "ccb.request", 2)
	t.Logf("span tree:\n%s", renderTree(w.rec.Ended()))

	rootSpan := waitSpan(t, w, "client")
	var outer, nested sdktrace.ReadOnlySpan
	for _, s := range spansNamed(w, "CCB_REQUEST") {
		if len(s.Links()) == 0 {
			outer = s
		} else {
			nested = s
		}
	}
	if outer == nil || nested == nil {
		t.Fatalf("want one CCB_REQUEST without a link and one with:\n%s", renderTree(w.rec.Ended()))
	}
	wantChild(t, outer, rootSpan)
	outerReq := childOf(t, w, "ccb.request", outer)
	wantChild(t, nested, rootSpan)
	wantAttr(t, nested, "cedar.trace_context", "parent")
	if l := nested.Links(); len(l) != 1 || l[0].SpanContext.SpanID() != outerReq.SpanContext().SpanID() {
		t.Errorf("CCB_REQUEST on the forwarded connection links %v, want the outside broker's ccb.request", l)
	}
	nestedReq := childOf(t, w, "ccb.request", nested)
	wantAttr(t, nestedReq, "ccb.outcome", "no_target")
	if len(nestedReq.Links()) != 0 || nestedReq.SpanKind() != trace.SpanKindInternal {
		t.Errorf("the request span is %s with links %v; want an internal child with none", nestedReq.SpanKind(), nestedReq.Links())
	}
	assertPrivate(t, w.rec.Ended(), "nested-claim-secret")
}
