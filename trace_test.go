package ccbserver

import (
	"context"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/ccb"
)

// traceRecorder is a Tracing whose hooks record what the broker reported.
type traceRecorder struct {
	mu        sync.Mutex
	requests  []TracedRequest
	results   []RequestResult
	relays    []TracedRelay
	relayRes  []RelayResult
	registers []RegisterResult
	// relayCtxOK reports, per relay, that the hook got the context the
	// request hook returned.
	relayCtxOK []bool
	done       chan struct{} // receives once per finished relay
}

type traceCtxKey struct{}

func newTraceRecorder() *traceRecorder {
	return &traceRecorder{done: make(chan struct{}, 8)}
}

func (r *traceRecorder) tracing() *Tracing {
	return &Tracing{
		Request: func(ctx context.Context, req TracedRequest) (context.Context, func(RequestResult)) {
			r.mu.Lock()
			r.requests = append(r.requests, req)
			r.mu.Unlock()
			return context.WithValue(ctx, traceCtxKey{}, req.Op), func(res RequestResult) {
				r.mu.Lock()
				r.results = append(r.results, res)
				r.mu.Unlock()
			}
		},
		Relay: func(ctx context.Context, rel TracedRelay) func(RelayResult) {
			r.mu.Lock()
			r.relays = append(r.relays, rel)
			r.relayCtxOK = append(r.relayCtxOK, ctx.Value(traceCtxKey{}) == rel.Op)
			r.mu.Unlock()
			return func(res RelayResult) {
				r.mu.Lock()
				r.relayRes = append(r.relayRes, res)
				r.mu.Unlock()
				r.done <- struct{}{}
			}
		},
		Register: func(context.Context, TracedRegister) func(RegisterResult) {
			return func(res RegisterResult) {
				r.mu.Lock()
				r.registers = append(r.registers, res)
				r.mu.Unlock()
			}
		},
	}
}

func (r *traceRecorder) snapshot() traceRecorder {
	r.mu.Lock()
	defer r.mu.Unlock()
	return traceRecorder{
		requests:   append([]TracedRequest(nil), r.requests...),
		results:    append([]RequestResult(nil), r.results...),
		relays:     append([]TracedRelay(nil), r.relays...),
		relayRes:   append([]RelayResult(nil), r.relayRes...),
		registers:  append([]RegisterResult(nil), r.registers...),
		relayCtxOK: append([]bool(nil), r.relayCtxOK...),
	}
}

func startTracedServer(t *testing.T, tr *Tracing) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		PublicAddress:  ln.Addr().String(),
		Security:       plaintextSec(),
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

func contactID(t *testing.T, contact string) uint64 {
	t.Helper()
	_, id, ok := addresses.SplitCCBContact(contact)
	if !ok {
		t.Fatalf("bad contact %q", contact)
	}
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil {
		t.Fatalf("contact %q: %v", contact, err)
	}
	return n
}

// untilDeadline is a context that ends a little before the test binary runs out
// of time. It bounds a wait for another process or a real socket, where any
// shorter limit is a guess at how busy the machine is.
func untilDeadline(t *testing.T) context.Context {
	t.Helper()
	d, ok := t.Deadline()
	if !ok {
		return t.Context()
	}
	ctx, cancel := context.WithDeadline(t.Context(), d.Add(-time.Until(d)/10))
	t.Cleanup(cancel)
	return ctx
}

// waitFor polls cond until it holds or the deadline passes. The finish hooks
// run on the broker's goroutines, after the reply the client acted on.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTraceStandardRequest(t *testing.T) {
	rec := newTraceRecorder()
	addr := startTracedServer(t, rec.tracing())
	contact, stopTgt := startEchoTarget(t, addr)
	defer stopTgt()
	id := contactID(t, contact)

	waitFor(t, "the registration trace", func() bool { return len(rec.snapshot().registers) == 1 })
	if reg := rec.snapshot().registers[0]; reg.Outcome != TraceOK || reg.CCBID != id || reg.Reconnect || reg.Carrier {
		t.Errorf("register result = %+v, want ok for ccbid %d, not a reconnect", reg, id)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := ccb.Dial(ctx, contactsFor(t, contact), ccb.DialOptions{
		Security:   plaintextSec(),
		ListenAddr: "127.0.0.1:0",
		Timeout:    6 * time.Second,
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	assertEcho(t, conn)

	waitFor(t, "the request trace", func() bool { return len(rec.snapshot().results) == 1 })
	snap := rec.snapshot()
	if req := snap.requests[0]; req.Op != OpRequest || req.Authenticated {
		t.Errorf("traced request = %+v, want an unauthenticated %s", req, OpRequest)
	}
	res := snap.results[0]
	if res.Outcome != TraceOK || res.Mode != ModeStandard || res.CCBID != id {
		t.Errorf("request result = %+v, want ok, standard, ccbid %d", res, id)
	}
	if res.TargetAge <= 0 || res.TargetPending != 1 || res.Await <= 0 {
		t.Errorf("request result = %+v, want a target age, one pending request and an await time", res)
	}
	if len(snap.relays) != 0 {
		t.Errorf("standard mode reported %d relays; the broker relays nothing in it", len(snap.relays))
	}
}

func TestTraceProxyRequestAndRelay(t *testing.T) {
	rec := newTraceRecorder()
	addr := startTracedServer(t, rec.tracing())
	contact, stopTgt := startEchoTarget(t, addr)
	defer stopTgt()
	id := contactID(t, contact)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	started := time.Now() // the relay cannot start before this
	conn, err := ccb.Dial(ctx, contactsFor(t, contact), ccb.DialOptions{
		Security:         plaintextSec(),
		ProxyReturnAddr:  "<10.9.8.7:0?ccbid=" + contact + ">",
		RequireStreaming: true,
		Timeout:          6 * time.Second,
	})
	if err != nil {
		t.Fatalf("proxy Dial: %v", err)
	}
	assertEcho(t, conn)

	// The request is reported when the requester is answered, before the
	// relay ends.
	waitFor(t, "the request trace", func() bool { return len(rec.snapshot().results) == 1 })
	if snap := rec.snapshot(); len(snap.relayRes) != 0 {
		t.Fatalf("relay reported finished while the connection is open: %+v", snap.relayRes)
	}
	res := rec.snapshot().results[0]
	if res.Outcome != TraceOK || res.Mode != ModeProxy || res.CCBID != id || res.RouteHops != 0 {
		t.Errorf("request result = %+v, want ok, proxy, ccbid %d, no route", res, id)
	}

	// Hold the relay open for a known time, so its reported duration can be
	// checked against what the client saw.
	const hold = 150 * time.Millisecond
	time.Sleep(hold)
	conn.Close()
	select {
	case <-rec.done:
	case <-time.After(5 * time.Second):
		t.Fatal("relay was not reported finished after the connection closed")
	}
	elapsed := time.Since(started)
	snap := rec.snapshot()
	if len(snap.relays) != 1 || snap.relays[0] != (TracedRelay{Op: OpRequest, CCBID: id}) {
		t.Fatalf("relays = %+v, want one for ccbid %d", snap.relays, id)
	}
	if !snap.relayCtxOK[0] {
		t.Error("the relay hook did not get the context the request hook returned")
	}
	rr := snap.relayRes[0]
	// The echo is 4 bytes each way; the broker also replays the target's
	// reverse-connect hello to the requester, which the relay does not count.
	if rr.BytesToTarget != 4 || rr.BytesToRequester != 4 {
		t.Errorf("relay result = %+v, want the 4-byte echo each way", rr)
	}
	if rr.Duration < hold || rr.Duration > elapsed {
		t.Errorf("relay duration = %v, want between the %v the client held it and the %v since it dialed", rr.Duration, hold, elapsed)
	}
	if rr.Outcome != TraceOK || rr.NoHalfClose {
		t.Errorf("relay result = %+v, want a clean close", rr)
	}
}

func TestTraceRequestForUnknownTarget(t *testing.T) {
	rec := newTraceRecorder()
	addr := startTracedServer(t, rec.tracing())

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	contact := addr + "#4242"
	if _, err := ccb.Dial(ctx, []addresses.CCBContact{{BrokerAddr: addr, CCBID: "4242", Raw: contact}}, ccb.DialOptions{
		Security:   plaintextSec(),
		ListenAddr: "127.0.0.1:0",
		Timeout:    3 * time.Second,
	}); err == nil {
		t.Fatal("Dial to an unregistered ccbid succeeded")
	}
	waitFor(t, "the request trace", func() bool { return len(rec.snapshot().results) == 1 })
	if res := rec.snapshot().results[0]; res.Outcome != TraceNoTarget || res.CCBID != 4242 || res.Mode != "" {
		t.Errorf("request result = %+v, want no_target for ccbid 4242 with no mode", res)
	}
}

// TestTraceHooksAreOptional runs a request through a Tracing with no hooks
// set, and one whose hooks return nothing: neither may break the request.
func TestTraceHooksAreOptional(t *testing.T) {
	for name, tr := range map[string]*Tracing{
		"empty": {},
		"nil returns": {
			Request:  func(context.Context, TracedRequest) (context.Context, func(RequestResult)) { return nil, nil },
			Relay:    func(context.Context, TracedRelay) func(RelayResult) { return nil },
			Register: func(context.Context, TracedRegister) func(RegisterResult) { return nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
			addr := startTracedServer(t, tr)
			contact, stopTgt := startEchoTarget(t, addr)
			defer stopTgt()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			conn, err := ccb.Dial(ctx, contactsFor(t, contact), ccb.DialOptions{
				Security:         plaintextSec(),
				ProxyReturnAddr:  "<10.9.8.7:0?ccbid=" + contact + ">",
				RequireStreaming: true,
				Timeout:          6 * time.Second,
			})
			if err != nil {
				t.Fatalf("proxy Dial: %v", err)
			}
			defer conn.Close()
			assertEcho(t, conn)
		})
	}
}

// TestLibraryImportsNoTracingSDK keeps OpenTelemetry out of the broker
// library. Hosts that embed it (a collector serving CCB on its own socket)
// get the hooks and choose their own tracing; only the daemon's tracing
// package may import the SDK.
func TestLibraryImportsNoTracingSDK(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go toolchain on PATH")
	}
	out, err := exec.Command("go", "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if strings.HasPrefix(pkg, "go.opentelemetry.io/") {
			t.Errorf("the ccbserver library depends on %s", pkg)
		}
	}
}
