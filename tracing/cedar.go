package tracing

import (
	"context"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// The hooks in this file turn cedar's per-command trace hooks into spans: the
// command server's TraceCommand (the broker's own commands, or any Go CEDAR
// daemon's), a ccb.Listener's TraceReverseConnect (an inside broker's upstream
// registration, or a Go target's), and a client's TraceCommand. cedar makes the
// first trust decision (TracedCommand.Trusted: authenticated and encrypted);
// the command hook narrows it to the identities configured with TrustedPeers.
//
// No span here carries an address, a peer identity, a session id or key, a
// connect id or an error message.

// Option configures Hooks and CommandHook.
type Option func(*options)

type options struct {
	trust trustPolicy
}

func buildOptions(opts []Option) options {
	var o options
	for _, f := range opts {
		f(&o)
	}
	return o
}

// TrustedPeers names the identities whose trace context a command span takes
// as its parent, as CCB_OTEL_TRUSTED_PEERS lists them. An entry is a full
// identity ("condor@pool.example.org"), "*@domain" for every identity in a
// domain, or "*" for any peer. cedar's own rule applies first: whatever this
// says, a context is a parent only from a peer that authenticated over an
// encrypted session. Any other context becomes a link on a span this process
// roots and samples itself. With no TrustedPeers, no peer's context is a
// parent.
func TrustedPeers(ids ...string) Option {
	return func(o *options) {
		for _, id := range ids {
			if id = strings.TrimSpace(id); id != "" {
				o.trust.add(id)
			}
		}
	}
}

// trustPolicy is the TrustedPeers list.
type trustPolicy struct {
	any     bool
	exact   map[string]struct{}
	domains []string // "@domain" suffixes
}

func (p *trustPolicy) add(id string) {
	switch {
	case id == "*":
		p.any = true
	case strings.HasPrefix(id, "*@") && len(id) > 2:
		p.domains = append(p.domains, id[1:])
	default:
		if p.exact == nil {
			p.exact = make(map[string]struct{})
		}
		p.exact[id] = struct{}{}
	}
}

// allows reports whether the peer neg authenticated is on the list. It is
// asked only of a command cedar already trusts.
func (p *trustPolicy) allows(neg *security.SecurityNegotiation) bool {
	if neg == nil || !neg.Authentication || neg.User == "" {
		return false
	}
	if p.any {
		return true
	}
	if _, ok := p.exact[neg.User]; ok {
		return true
	}
	for _, d := range p.domains {
		if strings.HasSuffix(neg.User, d) {
			return true
		}
	}
	return false
}

// spanContext converts a cedar trace context to OpenTelemetry's, as a remote
// span context. The layouts match, so it copies arrays.
func spanContext(t rpctrace.TraceContext) trace.SpanContext {
	return trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    trace.TraceID(t.TraceID),
		SpanID:     trace.SpanID(t.SpanID),
		TraceFlags: trace.TraceFlags(t.Flags),
		Remote:     true,
	})
}

// Inject returns the span context ctx carries in cedar's form, for
// SecurityConfig.TraceContext or ccb.SetTraceParent. cedar sends it only when
// it is valid and sampled.
func Inject(ctx context.Context) (rpctrace.TraceContext, bool) {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return rpctrace.TraceContext{}, false
	}
	return rpctrace.TraceContext{
		TraceID: [16]byte(sc.TraceID()),
		SpanID:  [8]byte(sc.SpanID()),
		Flags:   byte(sc.TraceFlags()),
	}, true
}

// linkKey marks a trace context the next span started should link to rather
// than take as its parent (Remote with trusted false).
type linkKey struct{}

// Remote returns ctx carrying t: as the remote parent of the next span when
// trusted, otherwise as a link that span adds while rooting a trace of its
// own.
func Remote(ctx context.Context, t rpctrace.TraceContext, trusted bool) context.Context {
	if !t.IsValid() {
		return ctx
	}
	if trusted {
		return trace.ContextWithRemoteSpanContext(ctx, spanContext(t))
	}
	return context.WithValue(ctx, linkKey{}, spanContext(t))
}

// takeLink returns the link Remote left on ctx, if any, and ctx with it
// cleared, so the span that takes it is the only one that links.
func takeLink(ctx context.Context) (context.Context, []trace.Link) {
	sc, ok := ctx.Value(linkKey{}).(trace.SpanContext)
	if !ok || !sc.IsValid() {
		return ctx, nil
	}
	return context.WithValue(ctx, linkKey{}, trace.SpanContext{}), []trace.Link{{SpanContext: sc}}
}

// commandNames names the commands a broker serves and sends, which cedar's
// command table does not.
var commandNames = map[int]string{
	commands.CCB_REGISTER:           "CCB_REGISTER",
	commands.CCB_REQUEST:            "CCB_REQUEST",
	commands.CCB_REVERSE_CONNECT:    "CCB_REVERSE_CONNECT",
	commands.CCB_PROXY_CONNECT:      "CCB_PROXY_CONNECT",
	commands.CCB_GET_TUNNEL_ADDRESS: "CCB_GET_TUNNEL_ADDRESS",
	ccbserver.CommandFinishLogin:    "CCB_FINISH_LOGIN",
	commands.DC_NOP:                 "DC_NOP",
	commands.DC_AUTHENTICATE:        "DC_AUTHENTICATE",
	commands.DC_SEC_QUERY:           "DC_SEC_QUERY",
}

// commandName is the span name and rpc.method of a CEDAR command: its name,
// or "cedar.command" for one this package and cedar's table do not know (its
// number is the cedar.command attribute).
func commandName(cmd int) string {
	if n, ok := commandNames[cmd]; ok {
		return n
	}
	if n := commands.GetCommandName(cmd); n != "" {
		return n
	}
	return "cedar.command"
}

// The values of cedar.trace_context, how a command span used the trace
// context its peer sent.
const (
	traceParent = "parent" // trusted: the span is its child
	traceLink   = "link"   // not trusted, or a follow-on: the span links to it
)

// CommandHook returns a cedar command server TraceCommand hook recording each
// command as a server span named for the command: its handshake (the span
// starts when the handshake did), dispatch and handler, ended when the handler
// returns or calls Conn.FinishTrace. The handler runs under the span, so the
// broker's ccb.request and ccb.register spans are its children.
//
// The span is the child of the peer's trace context only when cedar trusts it
// (authenticated, encrypted) and the peer is one TrustedPeers names. Any other
// context, and the connection's context on a follow-on command of a
// kept-alive connection, is a link on a span this process roots, which its own
// sampler decides. Raw commands (CCB_REVERSE_CONNECT) get no span: they carry
// no context, and their work is part of the request they answer.
func CommandHook(tp trace.TracerProvider, opts ...Option) func(context.Context, cedarserver.TracedCommand) (context.Context, func(cedarserver.TraceResult)) {
	return commandHook(tp.Tracer(tracerName), buildOptions(opts))
}

func commandHook(tracer trace.Tracer, o options) func(context.Context, cedarserver.TracedCommand) (context.Context, func(cedarserver.TraceResult)) {
	return func(ctx context.Context, cmd cedarserver.TracedCommand) (context.Context, func(cedarserver.TraceResult)) {
		if cmd.Raw {
			return nil, nil
		}
		ctx, links := takeLink(ctx)
		name := commandName(cmd.Command)
		startOpts := []trace.SpanStartOption{
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(rpcSystem, attribute.String("rpc.method", name)),
		}
		disposition := ""
		parentCtx := ctx
		if cmd.Trace.IsValid() {
			// cedar put the context on ctx only for a trusted, non-follow-on
			// command; TrustedPeers can only narrow that.
			if tc, ok := rpctrace.TraceContextFromContext(ctx); ok && tc == cmd.Trace &&
				cmd.Trusted && !cmd.FollowOn && o.trust.allows(cmd.Negotiation) {
				parentCtx = trace.ContextWithRemoteSpanContext(ctx, spanContext(tc))
				disposition = traceParent
			} else {
				links = append(links, trace.Link{SpanContext: spanContext(cmd.Trace)})
				disposition = traceLink
			}
		}
		if disposition != traceParent {
			// Whatever ctx carries, a command without a trusted parent is
			// the start of this process's work: root it, at this process's
			// own sampling ratio.
			startOpts = append(startOpts, trace.WithNewRoot())
		}
		if len(links) > 0 {
			startOpts = append(startOpts, trace.WithLinks(links...))
		}
		if neg := cmd.Negotiation; neg != nil && !cmd.FollowOn && !neg.HandshakeStart.IsZero() {
			startOpts = append(startOpts, trace.WithTimestamp(neg.HandshakeStart))
		}
		hctx, span := tracer.Start(parentCtx, name, startOpts...)
		// Handlers that forward a context with rpctrace.TraceContextFromContext
		// forward this span, never the peer's context.
		if t, ok := Inject(hctx); ok {
			hctx = rpctrace.ContextWithTraceContext(hctx, t)
		}
		if !span.IsRecording() {
			return hctx, nil
		}
		attrs := make([]attribute.KeyValue, 0, 8)
		attrs = append(attrs, attribute.Int("cedar.command", cmd.Command))
		if disposition != "" {
			attrs = append(attrs, attribute.String("cedar.trace_context", disposition))
		}
		if cmd.FollowOn {
			attrs = append(attrs, attribute.Bool("cedar.follow_on", true), attribute.Int("cedar.sequence", cmd.Sequence))
		}
		if neg := cmd.Negotiation; neg != nil {
			attrs = append(attrs,
				attribute.Bool("cedar.authenticated", neg.Authentication),
				attribute.Bool("cedar.encrypted", neg.Encryption),
				attribute.Bool("cedar.session_resumed", neg.SessionResumed),
			)
			if neg.Authentication && neg.NegotiatedAuth != "" {
				attrs = append(attrs, attribute.String("cedar.auth_method", string(neg.NegotiatedAuth)))
			}
			if !cmd.FollowOn && neg.HandshakeDuration > 0 {
				attrs = append(attrs, attribute.Float64("cedar.handshake_ms", ms(neg.HandshakeDuration)))
			}
		}
		span.SetAttributes(attrs...)
		return hctx, func(res cedarserver.TraceResult) { finishCommand(span, res) }
	}
}

func finishCommand(span trace.Span, res cedarserver.TraceResult) {
	attrs := make([]attribute.KeyValue, 0, 6)
	attrs = append(attrs,
		attribute.String("cedar.outcome", res.Class.String()),
		attribute.Int64("cedar.bytes_sent", int64(res.BytesSent)),
		attribute.Int64("cedar.bytes_received", int64(res.BytesReceived)),
	)
	if res.KeptOpen {
		attrs = append(attrs, attribute.Bool("cedar.kept_open", true))
	}
	if res.KeepAlive {
		attrs = append(attrs, attribute.Bool("cedar.keep_alive", true))
	}
	if res.FinishedEarly {
		attrs = append(attrs, attribute.Bool("cedar.finished_early", true))
	}
	span.SetAttributes(attrs...)
	switch res.Class {
	case rpctrace.ErrorNone, rpctrace.ErrorCanceled:
	default:
		span.SetStatus(codes.Error, res.Class.String())
	}
	span.End()
}

// The outcomes of a ccb.reverse_connect span.
const (
	reverseOK          = "ok"
	reverseDialFailed  = "dial_failed"
	reverseHelloFailed = "hello_failed"
)

// ReverseConnectHook returns a ccb.Listener TraceReverseConnect hook recording
// each reverse connection a registered daemon makes for a CCB request as a
// client span, ccb.reverse_connect: the dial back to the requester (or, in
// proxy mode, to the broker) and the hello. It ends before the connection is
// handed to the listener's handler; the command the requester then sends on it
// is a span of the daemon's command server, parented by the requester through
// its own handshake.
//
// The broker's forwarded context (CCBTraceParent) is the parent only when the
// registration connection it came over is encrypted, so it is the word of the
// broker this daemon registered with, unaltered. Otherwise it is a link.
func ReverseConnectHook(tp trace.TracerProvider) func(context.Context, ccb.TracedReverseConnect) func(ccb.ReverseConnectResult) {
	return reverseConnectHook(tp.Tracer(tracerName))
}

func reverseConnectHook(tracer trace.Tracer) func(context.Context, ccb.TracedReverseConnect) func(ccb.ReverseConnectResult) {
	return func(ctx context.Context, r ccb.TracedReverseConnect) func(ccb.ReverseConnectResult) {
		startOpts := []trace.SpanStartOption{trace.WithSpanKind(trace.SpanKindClient)}
		disposition := ""
		if tc, ok := rpctrace.TraceContextFromContext(ctx); ok && r.TraceProtected && tc == r.Trace && tc.IsValid() {
			ctx = trace.ContextWithRemoteSpanContext(ctx, spanContext(tc))
			disposition = traceParent
		} else {
			startOpts = append(startOpts, trace.WithNewRoot())
			if r.Trace.IsValid() {
				startOpts = append(startOpts, trace.WithLinks(trace.Link{SpanContext: spanContext(r.Trace)}))
				disposition = traceLink
			}
		}
		_, span := tracer.Start(ctx, "ccb.reverse_connect", startOpts...)
		if !span.IsRecording() {
			return nil
		}
		span.SetAttributes(attribute.Bool("ccb.proxied", r.Proxied))
		if disposition != "" {
			span.SetAttributes(attribute.String("ccb.trace_context", disposition))
		}
		return func(res ccb.ReverseConnectResult) {
			outcome := reverseOK
			if res.Class != rpctrace.ErrorNone {
				// cedar reports a failed hello as a dial error too; only a
				// hello that was attempted took any time.
				outcome = reverseDialFailed
				if res.Hello > 0 {
					outcome = reverseHelloFailed
				}
				span.SetStatus(codes.Error, outcome)
			}
			span.SetAttributes(
				attribute.String("ccb.outcome", outcome),
				attribute.Float64("ccb.dial_ms", ms(res.Dial)),
			)
			if res.HelloWritten || res.Hello > 0 {
				span.SetAttributes(attribute.Float64("ccb.hello_ms", ms(res.Hello)))
			}
			span.End()
		}
	}
}

// ClientCommandHook returns a cedar ClientConfig.TraceCommand hook recording a
// command a Go client sends as a client span, ended when the client is closed.
// For a connection brokered by CCB it records the requester's half of the
// broker's ccb.await_ms: the mode, how many brokers were tried, and the time
// to the winning broker's handshake, to its reply and to the reverse
// connection. Pair it with SecurityConfig.TraceContext = Inject so the server
// side of the command (the broker's CCB_REQUEST span, then the target's
// command span) becomes its child.
//
// The broker's and the daemon's addresses, and the error, are not recorded.
func ClientCommandHook(tp trace.TracerProvider) func(context.Context, client.TracedCommand) (context.Context, func(client.TraceResult)) {
	tracer := tp.Tracer(tracerName)
	return func(ctx context.Context, cmd client.TracedCommand) (context.Context, func(client.TraceResult)) {
		name := commandName(cmd.Command)
		ctx, span := tracer.Start(ctx, name,
			trace.WithSpanKind(trace.SpanKindClient),
			trace.WithAttributes(rpcSystem, attribute.String("rpc.method", name)))
		if !span.IsRecording() {
			return ctx, nil
		}
		return ctx, func(res client.TraceResult) { finishClient(span, res) }
	}
}

func finishClient(span trace.Span, res client.TraceResult) {
	attrs := make([]attribute.KeyValue, 0, 14)
	attrs = append(attrs,
		attribute.String("cedar.outcome", res.Class.String()),
		attribute.String("cedar.route", res.Dial.Route.String()),
		attribute.Float64("cedar.dial_ms", ms(res.Dial.Duration)),
		attribute.Int64("cedar.bytes_sent", int64(res.BytesSent)),
		attribute.Int64("cedar.bytes_received", int64(res.BytesReceived)),
	)
	if res.Dial.Attempts > 1 {
		attrs = append(attrs, attribute.Int("cedar.attempts", res.Dial.Attempts))
	}
	if d := res.Dial.CCB; res.Dial.Route == client.RouteCCB && d.Mode != 0 {
		attrs = append(attrs,
			attribute.String("ccb.dial.mode", d.Mode.String()),
			attribute.Int("ccb.dial.brokers_tried", d.BrokersTried),
			attribute.Float64("ccb.dial.broker_dial_ms", ms(d.BrokerDial)),
		)
		if d.BrokerReply > 0 {
			attrs = append(attrs, attribute.Float64("ccb.dial.broker_reply_ms", ms(d.BrokerReply)))
		}
		if d.AcceptWait > 0 {
			attrs = append(attrs, attribute.Float64("ccb.dial.accept_wait_ms", ms(d.AcceptWait)))
		}
	}
	if neg := res.Negotiation; neg != nil {
		attrs = append(attrs,
			attribute.Bool("cedar.authenticated", neg.Authentication),
			attribute.Bool("cedar.encrypted", neg.Encryption),
			attribute.Bool("cedar.session_resumed", neg.SessionResumed),
			attribute.Float64("cedar.handshake_ms", ms(neg.HandshakeDuration)),
		)
		if neg.Authentication && neg.NegotiatedAuth != "" {
			attrs = append(attrs, attribute.String("cedar.auth_method", string(neg.NegotiatedAuth)))
		}
	}
	span.SetAttributes(attrs...)
	if res.Class != rpctrace.ErrorNone {
		span.SetStatus(codes.Error, res.Class.String())
	}
	span.End()
}
