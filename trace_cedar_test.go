package ccbserver

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
)

// These tests drive the hooks that need cedar's per-command tracing: the
// command hook the broker installs on its own server, the trace context it
// forwards to a target (CCBTraceParent), and what tracing costs when it is
// off.

var sampledCtx = rpctrace.TraceContext{
	TraceID: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
	SpanID:  [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
	Flags:   0x01,
}

// commandRecorder is a Tracing.Command hook recording each command and how
// it finished.
type commandRecorder struct {
	mu   sync.Mutex
	cmds []cedarserver.TracedCommand
	res  map[int][]cedarserver.TraceResult
}

func (r *commandRecorder) hook(ctx context.Context, cmd cedarserver.TracedCommand) (context.Context, func(cedarserver.TraceResult)) {
	r.mu.Lock()
	r.cmds = append(r.cmds, cmd)
	r.mu.Unlock()
	return ctx, func(res cedarserver.TraceResult) {
		r.mu.Lock()
		if r.res == nil {
			r.res = map[int][]cedarserver.TraceResult{}
		}
		r.res[cmd.Command] = append(r.res[cmd.Command], res)
		r.mu.Unlock()
	}
}

func (r *commandRecorder) results(cmd int) []cedarserver.TraceResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]cedarserver.TraceResult(nil), r.res[cmd]...)
}

// metaTarget registers a listener whose handler reports each InboundMeta and
// echoes four bytes.
func metaTarget(t *testing.T, broker string, metas chan<- ccb.InboundMeta) string {
	t.Helper()
	lis := ccb.NewListener(ccb.ListenerConfig{
		BrokerAddr:        broker,
		Security:          plaintextSec(),
		Name:              "meta-target",
		HeartbeatInterval: 30 * time.Second,
		Handler: func(conn net.Conn, meta ccb.InboundMeta) {
			metas <- meta
			defer conn.Close()
			buf := make([]byte, 4)
			if _, err := conn.Read(buf); err == nil {
				_, _ = conn.Write(buf)
			}
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = lis.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c := lis.Contact(); c != "" {
			return c
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("target did not register in time")
	return ""
}

// TestCommandHookSpansEndAtTheReply: the broker installs Tracing.Command on
// its cedar server, and the commands whose handlers live as long as their
// connection -- a registration, a proxied request, the raw reverse connect
// that feeds it -- report at the reply (FinishTrace), not when the
// connection closes.
func TestCommandHookSpansEndAtTheReply(t *testing.T) {
	rec := &commandRecorder{}
	addr := startTracedServer(t, &Tracing{Command: rec.hook})
	contact, stop := startEchoTarget(t, addr)
	defer stop()

	waitFor(t, "the registration's command report", func() bool { return len(rec.results(ccb.CommandRegister)) == 1 })
	if res := rec.results(ccb.CommandRegister)[0]; !res.FinishedEarly {
		t.Errorf("CCB_REGISTER reported %+v, want it finished early, at the reply", res)
	}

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
	// The relay is still open; both commands that set it up have reported.
	waitFor(t, "the proxied request's command report", func() bool { return len(rec.results(ccb.CommandRequest)) == 1 })
	waitFor(t, "the reverse connect's command report", func() bool { return len(rec.results(ccb.CommandReverseConnect)) == 1 })
	if res := rec.results(ccb.CommandRequest)[0]; !res.FinishedEarly || res.Class != rpctrace.ErrorNone {
		t.Errorf("proxied CCB_REQUEST reported %+v, want ok and finished early", res)
	}
	if res := rec.results(ccb.CommandReverseConnect)[0]; !res.FinishedEarly {
		t.Errorf("CCB_REVERSE_CONNECT reported %+v, want finished early", res)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for _, c := range rec.cmds {
		if c.Command == ccb.CommandReverseConnect && !c.Raw {
			t.Errorf("CCB_REVERSE_CONNECT traced as %+v, want raw", c)
		}
	}
}

// TestTraceParentIsForwardedOnlyWhenSampled: the forwarded request carries
// CCBTraceParent exactly when Tracing.Inject reports a valid, sampled
// context, in both standard and proxy mode; otherwise the forwarded ad is
// what it was without tracing.
func TestTraceParentIsForwardedOnlyWhenSampled(t *testing.T) {
	unsampled := sampledCtx
	unsampled.Flags = 0
	cases := []struct {
		name   string
		tr     *Tracing
		wantTC bool
	}{
		{"off", nil, false},
		{"no inject", &Tracing{}, false},
		{"unsampled", &Tracing{Inject: func(context.Context) (rpctrace.TraceContext, bool) { return unsampled, true }}, false},
		{"invalid", &Tracing{Inject: func(context.Context) (rpctrace.TraceContext, bool) { return rpctrace.TraceContext{Flags: 1}, true }}, false},
		{"sampled", &Tracing{Inject: func(context.Context) (rpctrace.TraceContext, bool) { return sampledCtx, true }}, true},
	}
	for _, tc := range cases {
		for _, proxy := range []bool{false, true} {
			name := tc.name + "/standard"
			if proxy {
				name = tc.name + "/proxy"
			}
			t.Run(name, func(t *testing.T) {
				addr := startTracedServer(t, tc.tr)
				metas := make(chan ccb.InboundMeta, 1)
				contact := metaTarget(t, addr, metas)
				opts := ccb.DialOptions{Security: plaintextSec(), ListenAddr: "127.0.0.1:0", Timeout: 6 * time.Second}
				if proxy {
					opts = ccb.DialOptions{Security: plaintextSec(), ProxyReturnAddr: "<10.9.8.7:0?ccbid=" + contact + ">", RequireStreaming: true, Timeout: 6 * time.Second}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				conn, err := ccb.Dial(ctx, contactsFor(t, contact), opts)
				if err != nil {
					t.Fatalf("Dial: %v", err)
				}
				defer conn.Close()
				assertEcho(t, conn)
				meta := <-metas
				if got := meta.Trace.IsValid(); got != tc.wantTC {
					t.Fatalf("forwarded trace context %+v, want present=%v", meta.Trace, tc.wantTC)
				}
				if tc.wantTC && meta.Trace != sampledCtx {
					t.Errorf("forwarded %+v, want %+v", meta.Trace, sampledCtx)
				}
				if meta.TraceProtected {
					t.Error("a plaintext registration reported as protected")
				}
			})
		}
	}
}

// TestNextHopSecurityLeavesTheCallersConfig: tracing gives the next-hop
// handshake the broker's context through a copy; the caller's config, which
// it may share, is never changed, and one the caller already traces is kept.
func TestNextHopSecurityLeavesTheCallersConfig(t *testing.T) {
	inject := func(context.Context) (rpctrace.TraceContext, bool) { return sampledCtx, true }
	sec := plaintextSec()
	got := nextHopSecurity(sec, &Tracing{Inject: inject})
	if sec.TraceContext != nil {
		t.Fatal("nextHopSecurity changed the caller's config")
	}
	if got == sec || got.TraceContext == nil {
		t.Fatal("tracing on: want a copy carrying the broker's context")
	}
	if tc, _ := got.TraceContext(context.Background()); tc != sampledCtx {
		t.Errorf("copy sends %+v", tc)
	}
	if nextHopSecurity(sec, nil) != sec || nextHopSecurity(sec, &Tracing{}) != sec {
		t.Error("tracing off: want the caller's config itself")
	}
	own := plaintextSec()
	own.TraceContext = func(context.Context) (rpctrace.TraceContext, bool) { return rpctrace.TraceContext{}, false }
	if nextHopSecurity(own, &Tracing{Inject: inject}) != own {
		t.Error("a config with its own TraceContext was replaced")
	}
	if nextHopSecurity((*security.SecurityConfig)(nil), &Tracing{Inject: inject}) != nil {
		t.Error("nil config")
	}
}

// TestTracingOffAddsNoAllocations: with no Tracing, every trace site on the
// request and relay paths is a nil check, and counting the request in the
// broker's statistics allocates nothing. The relay's copy loop has no trace
// site at all; the hooks run only when a splice starts and ends.
func TestTracingOffAddsNoAllocations(t *testing.T) {
	ctx := context.Background()
	for name, cfg := range map[string]Config{
		"nil":   {},
		"empty": {Tracing: &Tracing{}},
		// A journal with registrations and requests not selected.
		"audit off": {AuditJournal: &fakeJournal{}},
	} {
		s := &Server{cfg: cfg, stats: newBrokerStats(0, 0, nil)}
		ad := ccb.NewAd(map[string]any{ccb.AttrCommand: ccb.CommandRequest})
		var conn cedarserver.Conn
		tgt := &target{id: 7, registeredAt: time.Now()}
		allocs := testing.AllocsPerRun(200, func() {
			var rtv requestTrace
			rctx := s.traceRequest(ctx, OpRequest, nil, &rtv)
			rt := &rtv
			rt.target(tgt)
			rt.result().Mode = ModeProxy
			s.injectTraceParent(rctx, ad)
			_ = s.remoteTrace(rctx, sampledCtx, true)
			rt.end(TraceOK)
			reg := s.traceRegister(ctx, &conn)
			reg.result().CCBID = 1
			reg.end(TraceOK)
			conn.FinishTrace()
		})
		if allocs != 0 {
			t.Errorf("%s Tracing: the untraced trace sites allocate %.0f times per request", name, allocs)
		}
		if _, ok := ad.Lookup(ccb.AttrCCBTraceParent); ok {
			t.Errorf("%s Tracing: the forwarded ad gained %s", name, ccb.AttrCCBTraceParent)
		}
	}
}

// TestRemoteHookSeesOnlyValidContexts: a forwarded request with no
// CCBTraceParent (a C++ broker's, or an unsampled one) never reaches
// Tracing.Remote, so a hook need not handle the zero context.
func TestRemoteHookSeesOnlyValidContexts(t *testing.T) {
	var calls int
	s := &Server{cfg: Config{Tracing: &Tracing{Remote: func(ctx context.Context, tc rpctrace.TraceContext, _ bool) context.Context {
		calls++
		return ctx
	}}}}
	ctx := context.Background()
	if got := s.remoteTrace(ctx, rpctrace.TraceContext{}, true); got != ctx || calls != 0 {
		t.Errorf("zero context: hook called %d times", calls)
	}
	_ = s.remoteTrace(ctx, sampledCtx, true)
	if calls != 1 {
		t.Errorf("valid context: hook called %d times, want 1", calls)
	}
}
