package tracing

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	ccbserver "github.com/bbockelm/golang-ccb"
)

func TestResolveEndpoint(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{in: "http://otel-collector:4318", want: "http://otel-collector:4318/v1/traces"},
		{in: "http://otel-collector:4318/", want: "http://otel-collector:4318/v1/traces"},
		{in: "https://otel.example.org/otlp", want: "https://otel.example.org/otlp/v1/traces"},
		{in: "http://otel-collector:4318/v1/traces", want: "http://otel-collector:4318/v1/traces"},
		{in: " http://otel-collector:4318 ", want: "http://otel-collector:4318/v1/traces"},
		{in: "otel-collector:4318", wantErr: true},
		{in: "grpc://otel-collector:4317", wantErr: true},
		{in: "http:///v1/traces", wantErr: true},
	}
	for _, tc := range cases {
		got, err := ResolveEndpoint(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ResolveEndpoint(%q) = %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ResolveEndpoint(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestStartRefusesABadRatio(t *testing.T) {
	for _, r := range []float64{-0.1, 1.5} {
		if _, err := Start(context.Background(), Config{Endpoint: "http://otel-collector:4318", SampleRatio: r}); err == nil {
			t.Errorf("Start accepted sample ratio %v", r)
		}
	}
}

func newRecorder(ratio float64) (*tracetest.SpanRecorder, *sdktrace.TracerProvider) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSampler(Sampler(ratio)), sdktrace.WithSpanProcessor(rec))
	return rec, tp
}

func sampledParent(t *testing.T) context.Context {
	t.Helper()
	tid, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	sid, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	return trace.ContextWithRemoteSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: tid, SpanID: sid, TraceFlags: trace.FlagsSampled, Remote: true,
	}))
}

// TestSamplerNeverRootsAtRatioZero: at the default ratio the broker records an
// operation only inside a trace someone else sampled.
func TestSamplerNeverRootsAtRatioZero(t *testing.T) {
	rec, tp := newRecorder(0)
	h := Hooks(tp)
	_, fin := h.Request(context.Background(), ccbserver.TracedRequest{Op: ccbserver.OpRequest})
	fin(ccbserver.RequestResult{Outcome: ccbserver.TraceOK})
	if n := len(rec.Ended()); n != 0 {
		t.Fatalf("ratio 0 recorded %d root spans", n)
	}
	_, fin = h.Request(sampledParent(t), ccbserver.TracedRequest{Op: ccbserver.OpRequest})
	fin(ccbserver.RequestResult{Outcome: ccbserver.TraceOK})
	if n := len(rec.Ended()); n != 1 {
		t.Fatalf("ratio 0 recorded %d spans under a sampled parent, want 1", n)
	}
	if got := rec.Ended()[0].Parent().SpanID().String(); got != "00f067aa0ba902b7" {
		t.Errorf("parent span = %s, want the remote parent", got)
	}
}

func attrs(s sdktrace.ReadOnlySpan) map[attribute.Key]attribute.Value {
	m := map[attribute.Key]attribute.Value{}
	for _, kv := range s.Attributes() {
		m[kv.Key] = kv.Value
	}
	return m
}

// TestHooksRecordARequestAndItsRelay checks the span shapes: a server span per
// request ended at the reply, and a relay span that is its child.
func TestHooksRecordARequestAndItsRelay(t *testing.T) {
	rec, tp := newRecorder(1)
	h := Hooks(tp)
	ctx, fin := h.Request(context.Background(), ccbserver.TracedRequest{
		Op: ccbserver.OpRequest, Peer: "condor@pool.example", Authenticated: true,
	})
	fin(ccbserver.RequestResult{
		Outcome: ccbserver.TraceOK, Mode: ccbserver.ModeProxy, CCBID: 42,
		TargetAge: time.Hour, TargetIdle: time.Minute, TargetPending: 1, Await: 3 * time.Millisecond,
	})
	relayFin := h.Relay(ctx, ccbserver.TracedRelay{Op: ccbserver.OpRequest, CCBID: 42})
	relayFin(ccbserver.RelayResult{BytesToTarget: 10, BytesToRequester: 20, Duration: time.Second})

	spans := rec.Ended()
	if len(spans) != 2 {
		t.Fatalf("recorded %d spans, want 2", len(spans))
	}
	req, relay := spans[0], spans[1]
	if req.Name() != "ccb.request" || req.SpanKind() != trace.SpanKindServer || req.Status().Code == codes.Error {
		t.Errorf("request span = %s/%v/%v", req.Name(), req.SpanKind(), req.Status())
	}
	ra := attrs(req)
	if ra["ccb.outcome"].AsString() != "ok" || ra["ccb.mode"].AsString() != "proxy" || ra["ccb.ccbid"].AsInt64() != 42 {
		t.Errorf("request attributes = %v", ra)
	}
	for k, v := range ra {
		if strings.Contains(v.String(), "condor@pool.example") {
			t.Errorf("request span attribute %s carries the peer identity", k)
		}
	}
	if relay.Name() != "ccb.relay" || relay.Parent().SpanID() != req.SpanContext().SpanID() {
		t.Errorf("relay span %s is not a child of the request span", relay.Name())
	}
	la := attrs(relay)
	if la["ccb.relay.bytes_to_target"].AsInt64() != 10 || la["ccb.relay.bytes_to_requester"].AsInt64() != 20 {
		t.Errorf("relay attributes = %v", la)
	}
}

func TestHooksMarkFailures(t *testing.T) {
	rec, tp := newRecorder(1)
	h := Hooks(tp)
	for _, o := range []ccbserver.TraceOutcome{ccbserver.TraceTimeout, ccbserver.TraceCancelled} {
		_, fin := h.Request(context.Background(), ccbserver.TracedRequest{Op: ccbserver.OpProxyConnect})
		fin(ccbserver.RequestResult{Outcome: o, Transport: ccbserver.TransportDirect, Dial: time.Millisecond})
	}
	fin := h.Register(context.Background(), ccbserver.TracedRegister{})
	fin(ccbserver.RegisterResult{Outcome: ccbserver.TraceOK, CCBID: 7, Reconnect: true})

	spans := rec.Ended()
	if len(spans) != 3 {
		t.Fatalf("recorded %d spans, want 3", len(spans))
	}
	if spans[0].Name() != "ccb.proxy_connect" || spans[0].Status().Code != codes.Error || spans[0].Status().Description != "timeout" {
		t.Errorf("timed-out request span = %s %v", spans[0].Name(), spans[0].Status())
	}
	if spans[1].Status().Code == codes.Error {
		t.Errorf("a request cancelled by shutdown is marked failed: %v", spans[1].Status())
	}
	if a := attrs(spans[2]); spans[2].Name() != "ccb.register" || a["ccb.ccbid"].AsInt64() != 7 || !a["ccb.reconnect"].AsBool() {
		t.Errorf("register span = %s %v", spans[2].Name(), a)
	}
}

func writeToken(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestReadTokenFileOpensAsRoot: the token is opened through OpenAsRoot and
// nothing else, so a process that can become root never reads it as the
// daemon's uid first.
func TestReadTokenFileOpensAsRoot(t *testing.T) {
	var opened []string
	prev := openAsRoot
	openAsRoot = func(path string) (*os.File, error) {
		opened = append(opened, path)
		return prev(path)
	}
	defer func() { openAsRoot = prev }()

	p := writeToken(t, "  tok3n-value\n", 0o600)
	tok, err := ReadTokenFile(p)
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		// The file is owned by root here, which is what root requires.
		if err != nil {
			t.Fatalf("ReadTokenFile as root: %v", err)
		}
	} else if err != nil {
		t.Fatalf("ReadTokenFile: %v", err)
	}
	if err == nil && tok != "tok3n-value" {
		t.Errorf("token = %q", tok)
	}
	if len(opened) != 1 || opened[0] != p {
		t.Errorf("opened %v, want exactly %s through OpenAsRoot", opened, p)
	}
}

func TestReadTokenFileRefusals(t *testing.T) {
	const secret = "s3cret-should-not-leak"
	cases := map[string]string{
		"group readable": writeToken(t, secret, 0o640),
		"empty":          writeToken(t, "  \n", 0o600),
		"inner space":    writeToken(t, "a b", 0o600),
		"missing":        filepath.Join(t.TempDir(), "absent"),
	}
	for name, p := range cases {
		_, err := ReadTokenFile(p)
		if err == nil {
			t.Errorf("%s: ReadTokenFile accepted it", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error quotes the token: %v", name, err)
		}
	}
}

func TestRequiredOwner(t *testing.T) {
	for _, tc := range []struct{ ruid, euid, want int }{
		{0, 0, 0},    // root
		{0, 1000, 0}, // under condor_master: real root, lowered effective uid
		{1000, 0, 0}, // setuid
		{1000, 1000, 1000},
	} {
		if got := requiredOwner(tc.ruid, tc.euid); got != tc.want {
			t.Errorf("requiredOwner(%d, %d) = %d, want %d", tc.ruid, tc.euid, got, tc.want)
		}
	}
}
