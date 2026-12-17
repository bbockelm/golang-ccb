// Package tracing records the broker's span points as OpenTelemetry spans.
//
// The broker library (package ccbserver) imports no tracing library: it calls
// the hooks in a ccbserver.Tracing. This package builds those hooks on an
// OpenTelemetry TracerProvider, and sets up the OTLP/HTTP exporter the htc-ccb
// daemon uses. A host that embeds the broker can use Hooks with its own
// provider.
//
// Spans carry operations, outcomes, ccbids, timings and byte counts. They never
// carry a connect id, a peer identity or address, or an error message: spans
// are exported off the host. See docs/design/TRACING.md.
package tracing

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// ServiceName is the service.name resource attribute of the daemon's spans.
const ServiceName = "htc-ccb"

// tracerName is the instrumentation scope of the broker's spans.
const tracerName = "github.com/bbockelm/golang-ccb"

// tracesPath is the OTLP/HTTP traces path, appended to a base endpoint URL.
const tracesPath = "/v1/traces"

// Config configures the exporter. Start is only called when Endpoint is set.
type Config struct {
	// Endpoint is the OTLP/HTTP base URL of a collector. Spans are posted to
	// <Endpoint>/v1/traces; a URL that already ends in /v1/traces is used as
	// given.
	Endpoint string
	// SampleRatio is the fraction of operations that start a trace of their
	// own, in [0,1]. An operation inside a trace a caller sampled is recorded
	// regardless. 0, the default, never starts one.
	SampleRatio float64
	// Token, when set, is sent as "Authorization: Bearer <Token>" on every
	// export. Read it with ReadTokenFile.
	Token string
	// ServiceVersion is the service.version resource attribute; empty omits it.
	ServiceVersion string
	// HostName is the host.name resource attribute; empty takes os.Hostname.
	HostName string
	// OnError, when set, receives the SDK's errors in place of OpenTelemetry's
	// default handler, which writes to stderr.
	OnError func(error)
	// TrustedPeers are the identities whose trace context the broker's
	// command spans take as their parent (see TrustedPeers).
	TrustedPeers []string
}

// Provider is a running TracerProvider exporting to an OTLP/HTTP collector.
type Provider struct {
	tp      *sdktrace.TracerProvider
	trusted []string
	// TracesURL is the URL spans are posted to.
	TracesURL string
}

// ResolveEndpoint resolves a configured endpoint to the URL spans are posted
// to. It refuses anything but an absolute http or https URL.
func ResolveEndpoint(endpoint string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return "", fmt.Errorf("tracing: endpoint %q: %w", endpoint, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("tracing: endpoint %q: want an http:// or https:// URL with a host", endpoint)
	}
	if !strings.HasSuffix(u.Path, tracesPath) {
		u.Path = strings.TrimSuffix(u.Path, "/") + tracesPath
	}
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

// Sampler records an operation inside a trace whose parent was sampled, and
// starts a trace for a fraction ratio of the rest. With ratio 0 it is
// ParentBased(NeverSample): the broker never roots a trace.
func Sampler(ratio float64) sdktrace.Sampler {
	return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))
}

// Start builds a TracerProvider that batches spans to cfg.Endpoint and
// installs it as the process's global provider. The caller must Shutdown the
// returned Provider on exit, which flushes what is still batched.
func Start(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("tracing: no endpoint")
	}
	if cfg.SampleRatio < 0 || cfg.SampleRatio > 1 {
		return nil, fmt.Errorf("tracing: sample ratio %v is outside [0,1]", cfg.SampleRatio)
	}
	tracesURL, err := ResolveEndpoint(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	expOpts := []otlptracehttp.Option{otlptracehttp.WithEndpointURL(tracesURL)}
	if cfg.Token != "" {
		expOpts = append(expOpts, otlptracehttp.WithHeaders(map[string]string{"Authorization": "Bearer " + cfg.Token}))
	}
	exp, err := otlptracehttp.New(ctx, expOpts...)
	if err != nil {
		return nil, fmt.Errorf("tracing: OTLP exporter: %w", err)
	}
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(resourceAttrs(cfg)...))
	if err != nil {
		_ = exp.Shutdown(ctx)
		return nil, fmt.Errorf("tracing: resource: %w", err)
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(Sampler(cfg.SampleRatio)),
	)
	if cfg.OnError != nil {
		otel.SetErrorHandler(otel.ErrorHandlerFunc(cfg.OnError))
	}
	otel.SetTracerProvider(tp)
	return &Provider{tp: tp, trusted: cfg.TrustedPeers, TracesURL: tracesURL}, nil
}

func resourceAttrs(cfg Config) []attribute.KeyValue {
	attrs := []attribute.KeyValue{attribute.String("service.name", ServiceName)}
	if cfg.ServiceVersion != "" {
		attrs = append(attrs, attribute.String("service.version", cfg.ServiceVersion))
	}
	host := cfg.HostName
	if host == "" {
		host, _ = os.Hostname()
	}
	if host != "" {
		attrs = append(attrs, attribute.String("host.name", host))
	}
	return attrs
}

// Hooks returns the broker hooks for this provider, trusting the identities
// in Config.TrustedPeers.
func (p *Provider) Hooks() *ccbserver.Tracing { return Hooks(p.tp, TrustedPeers(p.trusted...)) }

// Shutdown flushes batched spans and stops the exporter. ctx bounds the wait.
func (p *Provider) Shutdown(ctx context.Context) error { return p.tp.Shutdown(ctx) }

// rpcSystem is the rpc.system attribute of the broker's server spans.
var rpcSystem = attribute.String("rpc.system", "htcondor_cedar")

// Hooks returns a ccbserver.Tracing recording the broker's span points as
// spans from tp:
//
//   - a server span per CEDAR command the broker serves, named for the
//     command (CCB_REQUEST, CCB_REGISTER, ...; see CommandHook), where the
//     caller's trace context is honoured or linked;
//   - ccb.request, ccb.proxy_connect, ccb.inbound_relay: a span per request,
//     ended when the requester is answered. It is an internal span, the child
//     of its command's, or a server span when nothing in this process started
//     it (an inbound relay hop, or a host whose command server is untraced);
//   - ccb.relay: the splice that follows, a child of its request that
//     outlives it, ended when the relayed connection closes;
//   - ccb.register: a span per registration, ended at its reply, kinded as
//     ccb.request is;
//   - ccb.reverse_connect: an inside broker's reverse connection for a request
//     its upstream broker forwarded (see ReverseConnectHook).
//
// The broker forwards its own request span to the target (CCBTraceParent) and
// to a next-hop broker (the CCB_PROXY_CONNECT handshake) through Inject.
//
// Each span is a child of the span its context carries, if any; otherwise it
// starts a trace, which the sampler records at its ratio.
func Hooks(tp trace.TracerProvider, opts ...Option) *ccbserver.Tracing {
	tracer := tp.Tracer(tracerName)
	o := buildOptions(opts)
	return &ccbserver.Tracing{
		Command:        commandHook(tracer, o),
		Inject:         Inject,
		Remote:         Remote,
		ReverseConnect: reverseConnectHook(tracer),
		Request: func(ctx context.Context, r ccbserver.TracedRequest) (context.Context, func(ccbserver.RequestResult)) {
			ctx, startOpts := operationStart(ctx)
			ctx, span := tracer.Start(ctx, requestSpanName(r.Op), append(startOpts,
				trace.WithAttributes(rpcSystem, attribute.String("rpc.method", r.Op)))...)
			if !span.IsRecording() {
				return ctx, func(ccbserver.RequestResult) { span.End() }
			}
			return ctx, func(res ccbserver.RequestResult) { finishRequest(span, res) }
		},
		Relay: func(ctx context.Context, r ccbserver.TracedRelay) func(ccbserver.RelayResult) {
			_, span := tracer.Start(ctx, "ccb.relay", trace.WithSpanKind(trace.SpanKindInternal))
			if !span.IsRecording() {
				return func(ccbserver.RelayResult) { span.End() }
			}
			if r.CCBID != 0 {
				span.SetAttributes(attribute.Int64("ccb.ccbid", int64(r.CCBID)))
			}
			return func(res ccbserver.RelayResult) { finishRelay(span, res) }
		},
		Register: func(ctx context.Context, _ ccbserver.TracedRegister) func(ccbserver.RegisterResult) {
			ctx, startOpts := operationStart(ctx)
			_, span := tracer.Start(ctx, "ccb.register", append(startOpts,
				trace.WithAttributes(rpcSystem, attribute.String("rpc.method", "CCB_REGISTER")))...)
			if !span.IsRecording() {
				return func(ccbserver.RegisterResult) { span.End() }
			}
			return func(res ccbserver.RegisterResult) { finishRegister(span, res) }
		},
	}
}

// operationStart is how a request or registration span starts: an internal
// span under the command span this process started for it, or a server span
// when it is the first span here (no command hook ran, or the request arrived
// with no command: an inbound relay hop). A link Remote left on ctx is taken,
// and the span then roots a trace of its own.
func operationStart(ctx context.Context) (context.Context, []trace.SpanStartOption) {
	ctx, links := takeLink(ctx)
	kind := trace.SpanKindServer
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() && !sc.IsRemote() {
		kind = trace.SpanKindInternal
	}
	opts := []trace.SpanStartOption{trace.WithSpanKind(kind)}
	if len(links) > 0 {
		opts = append(opts, trace.WithNewRoot(), trace.WithLinks(links...))
	}
	return ctx, opts
}

func requestSpanName(op string) string {
	switch op {
	case ccbserver.OpRequest:
		return "ccb.request"
	case ccbserver.OpProxyConnect:
		return "ccb.proxy_connect"
	case ccbserver.OpInboundRelay:
		return "ccb.inbound_relay"
	case ccbserver.OpJobFlow:
		return "ccb.job_flow"
	}
	return "ccb." + strings.ToLower(op)
}

// setOutcome records o, and marks the span as failed unless o is a success
// or the broker's own shutdown. The description is the outcome's name alone,
// never an error message, which can quote an address.
func setOutcome(span trace.Span, o ccbserver.TraceOutcome) {
	span.SetAttributes(attribute.String("ccb.outcome", o.String()))
	if o != ccbserver.TraceOK && o != ccbserver.TraceCancelled {
		span.SetStatus(codes.Error, o.String())
	}
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func finishRequest(span trace.Span, res ccbserver.RequestResult) {
	setOutcome(span, res.Outcome)
	attrs := make([]attribute.KeyValue, 0, 12)
	if res.Mode != "" {
		attrs = append(attrs, attribute.String("ccb.mode", res.Mode))
	}
	if res.CCBID != 0 {
		attrs = append(attrs, attribute.Int64("ccb.ccbid", int64(res.CCBID)))
	}
	if res.RouteHops != 0 {
		attrs = append(attrs, attribute.Int("ccb.route_hops", res.RouteHops))
	}
	if res.CarrierHop {
		attrs = append(attrs, attribute.Bool("ccb.carrier_hop", true))
	}
	if res.TargetAge != 0 {
		attrs = append(attrs,
			attribute.Bool("ccb.target.carrier", res.TargetCarrier),
			attribute.Float64("ccb.target.age_s", res.TargetAge.Seconds()),
			attribute.Float64("ccb.target.idle_s", res.TargetIdle.Seconds()),
		)
	}
	if res.TargetPending != 0 {
		attrs = append(attrs, attribute.Int64("ccb.target.pending", res.TargetPending))
	}
	if res.Await != 0 {
		attrs = append(attrs, attribute.Float64("ccb.await_ms", ms(res.Await)))
	}
	if res.Transport != "" {
		attrs = append(attrs,
			attribute.String("ccb.transport", res.Transport),
			attribute.Float64("ccb.dial_ms", ms(res.Dial)),
		)
	}
	span.SetAttributes(attrs...)
	span.End()
}

func finishRelay(span trace.Span, res ccbserver.RelayResult) {
	setOutcome(span, res.Outcome)
	span.SetAttributes(
		attribute.Int64("ccb.relay.bytes_to_target", res.BytesToTarget),
		attribute.Int64("ccb.relay.bytes_to_requester", res.BytesToRequester),
	)
	if res.NoHalfClose {
		span.SetAttributes(attribute.Bool("ccb.relay.no_half_close", true))
	}
	span.End()
}

func finishRegister(span trace.Span, res ccbserver.RegisterResult) {
	setOutcome(span, res.Outcome)
	attrs := make([]attribute.KeyValue, 0, 4)
	if res.CCBID != 0 {
		attrs = append(attrs,
			attribute.Int64("ccb.ccbid", int64(res.CCBID)),
			attribute.Bool("ccb.reconnect", res.Reconnect),
			attribute.Bool("ccb.target.carrier", res.Carrier),
		)
	}
	if res.TunnelWait != 0 {
		attrs = append(attrs, attribute.Float64("ccb.tunnel_wait_ms", ms(res.TunnelWait)))
	}
	span.SetAttributes(attrs...)
	span.End()
}
