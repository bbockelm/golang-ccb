# OpenTelemetry tracing for the broker

Status: phase 1 (hooks in the library, exporter in the daemon) is implemented.
Phases 2 and 3 depend on per-RPC trace context in the Go CEDAR library
(`github.com/htcondor/cedar`), which does not exist yet. This document specifies
what they need from it.

Line references are to this repository at the commit that adds this file, to
cedar v0.7.18 (the version in `go.mod`), and to the HTCondor C++ tree at
`04ee392241`.

---

## 1. What one traced connection looks like

A client reaching a daemon behind NAT makes one logical RPC, but it spans three
processes and, in proxy mode, four connections:

```
client                         broker (htc-ccb)                    target (EP daemon)
  │  CCB_REQUEST ───────────────▶ ccb.request                        │
  │  (trace ctx in the CEDAR      │  lookup, limits                   │
  │   security ad: phase 2)       │  forward ─── registration conn ──▶ ccb.reverse_connect
  │                               │  (CCBTraceParent in the ad)       │  dial back
  │                               │  await ◀── result / reverse conn ─┘
  │  ◀── reply ───────────────────┘
  │                               ccb.relay (proxy mode only, lasts as long as the connection)
  │  real command, end-to-end CEDAR handshake ─────────────────────▶ cedar server span
  │  (trace ctx in that handshake's security ad: phase 2)
```

The aim is one trace: the client's span is the root, the broker's
`ccb.request` is its child, the target's reverse-connect span is the broker's
child, and the target's span for the real command is the client's child. Two
carriers make this work:

- **The CEDAR security-negotiation ad**, per RPC, for every hop that has its own
  handshake (client → broker, client → target, broker → next-hop broker). That
  is cedar's job (§8).
- **A new attribute in the CCB request ad the broker forwards to the target**,
  for the one hop that has no handshake: the target's persistent registration
  connection carries many requests over one session established days ago (§4).

---

## 2. Phases

| Phase | Needs | What it gives |
|---|---|---|
| 1 (this change) | nothing | Broker spans for requests, relays and registrations, rooted by the broker at `CCB_OTEL_SAMPLE_RATIO`. Off by default. |
| 2 | cedar server hook + client propagation | Broker spans parented by the client's span; the forwarded `CCBTraceParent`; trust decisions. |
| 3 | cedar `ccb.Listener` hook | The target's reverse-connect span, parented by the broker; inside-CCB relay hops parented across brokers. |

Phase 1 is useful alone: it answers "where did the 40 seconds go" for a sampled
fraction of requests (lookup, the target's queue of pending requests, how long
the broker waited for the target, how many bytes a relay carried and why it
ended) without anything on the client or target side.

---

## 3. Span points

### 3.1 Registration (CCB_REGISTER)

A registration is a persistent connection that lives as long as the target
daemon, often days. A span is exported only when it ends, so a span covering
the connection would be lost on every broker restart and would sit unexported
for its whole life. Instead:

| Span / record | Where | Ends |
|---|---|---|
| `ccb.register` (server span) | `handleRegister`, server.go:715 (hook started at :716) | at the reply, server.go:847 |
| heartbeats, result reports | `serveTarget`, server.go:862 | not spans; each updates `target.lastHeard` (server.go:884) |
| idle reap | `serveTarget`, `TargetIdleTimeout` deadline at server.go:872 | log only |
| deregistration, reconnect-record sweep | `removeTarget` server.go:916, `SweepReconnects` server.go:937 | log only |

`ccb.register` records the outcome (ok, denied, limited, bad_request,
not_ready, error), the ccbid, whether it reclaimed a prior ccbid (reconnect),
whether the target came over a carrier, and, for an inside broker, how long the
registration waited for the broker's own upstream registration
(`WaitTunnelReady`, server.go:757, bounded by `RequestTimeout`).

The registration's *health* is instead attached to every request that uses it:
each `ccb.request` carries `ccb.target.age_s` (since registration) and
`ccb.target.idle_s` (since the target last sent anything). A request that timed
out against a target idle for 50 minutes says "dead registration, not yet
reaped" without any long-lived span. Registration storms after a broker restart
show up as a burst of `ccb.register` spans with `ccb.reconnect=true`.

Phase 2 option: when a `ccb.register` is recorded, keep its span context on the
target and add it as a **link** on each request forwarded down it. Not a
parent: the registration is not part of the request's causality.

### 3.2 Request brokering (CCB_REQUEST)

One server span, `ccb.request`, from `handleRequest` (request.go:25, hook at
:26) until the requester is answered. Its outcome names every way a request
ends:

| Step | Where | Outcome on failure |
|---|---|---|
| read the request ad | request.go:29 | bad_request |
| authorize (READ) | request.go:36 | denied |
| per-source rate limit (waits up to `CCB_LIMIT_MAX_WAIT`) | request.go:41 | limited |
| missing ClaimId / MyAddress, malformed ccbid | request.go:56, :61 | bad_request |
| look up the target | request.go:67; carrier hop collapse :74 | no_target |
| choose standard or proxy | request.go:93 | — |
| per-target limits (`beginTargetRequest`, server.go:1038) | request.go:113 / proxy.go:79 | limited |
| forward on the registration connection | request.go:140 / proxy.go:138 | forward_failed |
| wait for the target | request.go:148 / proxy.go:146 | target_failed, timeout, cancelled |

The wait is bounded by `RequestTimeout` (default 60 s, server.go:454): in
standard mode for the target's result report, which arrives on the
registration connection and is routed by `deliverResult` (server.go:896); in
proxy mode for the target's raw `CCB_REVERSE_CONNECT` to the broker
(`handleReverseConnect`, proxy.go:265). The time spent is `ccb.await_ms`.

Attributes: `ccb.mode` (standard/proxy), `ccb.ccbid`, `ccb.route_hops`
(downstream hops for a tunnel), `ccb.carrier_hop`, `ccb.target.carrier`,
`ccb.target.age_s`, `ccb.target.idle_s`, `ccb.target.pending` (requests
outstanding to that target, this one included), `ccb.await_ms`.

**Standard mode ends at the reply.** The broker never sees the reverse
connection: the target dials the requester directly. The span ends when the
broker relays the target's result (request.go:148-163).

**Proxy mode ends at the reply too, and the relay is a separate span.** After
the reply and the replayed hello (proxy.go:146-163) the broker splices the two
sockets until both close, which for a shadow–starter connection is the life of
the job. `ccb.relay` (an internal span, started at proxy.go:170 via
`Server.splice`, trace.go:305) is a child of `ccb.request` that outlives it.
It records `ccb.relay.bytes_to_target`, `ccb.relay.bytes_to_requester`, its
duration, and the outcome: ok (both directions reached EOF), error (a copy
failed), timeout (the 30 s drain grace, proxy.go:298, cut it short), and
`ccb.relay.no_half_close` when the transport could not propagate a half-close.
Those are the numbers that separate "the relay broke" from "the application
gave up" (see `spliceStats`, proxy.go).

### 3.3 Inbound relay hop (inside CCB) and outbound proxy

| Span | Where | Notes |
|---|---|---|
| `ccb.inbound_relay` | `startInboundRelay`, proxy.go:212 (hook at :213) | An inside broker asked, over its upstream registration (upstream.go:57, handler :64, :74), to relay to the next hop. Same steps and outcomes as a proxy request, minus authorization. Phase 3 parents it on the upstream broker's `CCBTraceParent`. |
| `ccb.proxy_connect` | `handleProxyConnect`, outbound.go:117 (hook at :118) | CCB_PROXY_CONNECT. `ccb.transport` = direct or next_hop, `ccb.dial_ms` around `outbound.connect` (outbound.go:173); outcome unreachable when the dial fails. |
| `ccb.relay` | outbound.go:212 | As above. |

A next-hop transport (outbound.go:91) is itself a CEDAR client RPC
(`ccb.OutboundConnect`, outbound.go:97); with phase 2 cedar carries the context
in that handshake, and the next broker's `ccb.proxy_connect` becomes a child of
this one.

### 3.4 The reverse-connect leg on the target

This code is not in this repository. A target's registration and reverse
connect are cedar's `ccb.Listener` (cedar `ccb/listener.go`), which the broker
uses only in its inside-CCB role (upstream.go:57). The span belongs in cedar's
`brokerReg.handleRequest` (listener.go:383-443):

```
ccb.reverse_connect (target, child of the broker's ccb.request)
  dial MyAddress (listener.go:409; DialTimeout, default 30 s)
  write the CCB_REVERSE_CONNECT hello (listener.go:418)
  hand the conn to the Handler (listener.go:431-437)
  report the result to the broker (listener.go:442)
```

Outcome: ok, dial_failed, hello_failed. The target never records the
requester's address. §8.3 specifies the hook.

### 3.5 Raw CCB_REVERSE_CONNECT and the splice helper

`handleReverseConnect` (proxy.go:265) is a raw command: no handshake, no
authentication. It gets no span of its own; its arrival ends the await in
`ccb.request`. It never reads a trace context (§5).

The splice helper (`transport/splice`, `Helper.Serve` splice.go:115 and
`relay` :176; `cmd/htc-ccb-splice`) gets no tracing. By design it parses no
protocol and holds no configuration or credentials; it has nothing to read a
trace context from and nowhere to export to. Its work shows up on the outside
broker, where the carrier stream it opens arrives as an ordinary connection.

---

## 4. How the trace context crosses the broker

### 4.1 The attribute

The broker writes a W3C `traceparent` into the CCB request ad it forwards to
the target:

```
CCBTraceParent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
```

- **Name.** `CCBTraceParent`, in the namespace of the other CCB control
  attributes (`CCBRoute`, `CCBPriorHop`, `CCBProxyMode`). The constant belongs
  in cedar's `ccb` package beside them, because cedar's listener reads it.
- **Value.** A ClassAd string holding a W3C trace-context `traceparent`
  (version `00`, lowercase hex, 32-hex trace id, 16-hex span id, 2-hex flags).
  A string survives the old-ClassAd text wire format unchanged and needs no
  ClassAd type of its own. If cedar chooses the same text form for its
  security-ad attribute, both share one parser.
- **What is sent.** The broker's *own* `ccb.request` (or
  `ccb.inbound_relay`) span context, never the context it received. Only when
  that span is sampled, as dbrpc sends only sampled contexts
  (classad `dbrpc/frameext.go`, `WithTraceContext`): an unsampled request costs
  no bytes, and an untrusted caller's context is never forwarded verbatim.
- **Where it is written.** The two places the broker builds a forwarded
  request: request.go:133 (standard) and proxy.go:118 (proxy and relay hops).
  Both build a fresh ad, so nothing from the requester's ad leaks through
  unless copied explicitly.
- **Parsing.** Strict: anything that is not exactly a valid version-00
  traceparent with non-zero ids is ignored, as dbrpc ignores a malformed
  extension. It is advisory and never changes how a request is served.

`tracestate` is not carried. Nothing in the pool uses vendor trace state, and
an attribute that only grows the ad has no reader.

### 4.2 Hop by hop

| Hop | Carrier | Phase |
|---|---|---|
| client → entry broker | cedar security ad of the CCB_REQUEST handshake | 2 |
| broker → target (standard or proxy) | `CCBTraceParent` in the forwarded ad, on the registration connection | 2 writes, 3 reads |
| outer broker → inside broker (recursive inbound tunnel) | `CCBTraceParent` in the ad forwarded down the inside broker's upstream registration; read by cedar's listener, passed in `InboundMeta` | 3 |
| inside broker → next target | that broker's own `ccb.inbound_relay` context, in its forwarded ad | 2 writes, 3 reads |
| inside broker → next-hop broker (outbound) | cedar security ad of the CCB_PROXY_CONNECT handshake | 2 |
| client → target, the real command | cedar security ad of the end-to-end handshake through the reverse connection or relay | 2 |
| target → requester hello (`CCB_REVERSE_CONNECT`) | **nothing**; raw and unauthenticated | — |

Nothing is added to the CCB_REQUEST the client sends: that hop has a handshake,
and the security ad carries the context.

### 4.3 Interop with C++ HTCondor peers

The attribute is safe with every C++ peer, because every C++ reader looks up
attributes by name and ignores the rest, and every C++ writer builds its ads
from scratch.

| Peer | Evidence (HTCondor `src/ccb/`) | Effect |
|---|---|---|
| C++ **target** receiving a Go broker's forwarded request | `CCBListener::ReadMsgFromCCB` reads the ad and dispatches on `Command` only (ccb_listener.cpp:377-394). `HandleCCBRequest` looks up `MyAddress`, `ClaimId`, `RequestID` (required: it `EXCEPT`s only if one is *missing*) and optionally `Name` (ccb_listener.cpp:440-466). | Ignored. |
| C++ target's hello and result | `DoReversedCCBConnect` builds a fresh hello from `ClaimId`, `RequestID`, `MyAddress` and the three route attributes (ccb_listener.cpp:476-497) and writes it (:563-566). | Never echoes `CCBTraceParent`; the C++ target leg is untraced. |
| C++ **broker** relaying for a Go client to a Go target | `HandleRequest` reads the request with `getClassAd` and looks up `CCBID`, `MyAddress`, `ClaimId` (ccb_server.cpp:887, :911-913), `CCBRoute` and `CCBStreamingRequired` (:982, :935, :1008). `ForwardRequestToTarget` builds a fresh ad of `Command`, `MyAddress`, `ClaimId`, `Name`, `RequestID` (ccb_server.cpp:1195-1208); the proxy path likewise adds only the route attributes (:1461-1480). | Dropped, safely. The target leg starts no child; the client → target command span is still joined through the end-to-end handshake. |
| C++ broker receiving a Go target's result report | `HandleRequestResultsMsg` looks up `Command`, `Result`, `ErrorString`, `RequestID`, `ClaimId` (ccb_server.cpp:1075-1090). | Any attribute a Go target adds later is ignored. |
| C++ **client** | Builds its CCB_REQUEST from named attributes (ccb_client.cpp:250-261, :577-584); reads the proxied hello by `ClaimId` only (:299-305; standard path `ReverseConnectCommandHandler`, :1661). | Sends no context; the Go broker roots at its ratio. |

The Go side is equally tolerant today: cedar's listener reads the forwarded ad
by name (listener.go:383-443) and the Go broker reads requests by name
(request.go:29-61), so a broker that writes `CCBTraceParent` before any target
reads it changes nothing.

---

## 5. Trust model

A trace context is an assertion by whoever sent it: "this work belongs to my
trace, and I sampled it". Honoring it as a **parent** lets the sender graft
spans into a trace of its choosing and decide what this process records and
exports. So:

1. **A parent only from an authenticated, trusted party over a protected
   channel.** Everything else becomes a **link** on a span this process roots
   itself, and that root is sampled by this process's own ratio, never by the
   sender's flag. The trace backend keeps the connection; the sender controls
   nothing.

2. **Per hop:**

   | Source | Parent when | Otherwise |
   |---|---|---|
   | client's security ad on CCB_REQUEST (READ, often unauthenticated) | the session authenticated and the identity matches `CCB_OTEL_TRUSTED_PEERS` | link |
   | requester's security ad on CCB_PROXY_CONNECT (DAEMON) | same rule; normally a trusted inside broker | link |
   | `CCBTraceParent` on the target's registration connection | the registration session is integrity-protected (the ad came from the broker the target authenticated to and configured as its CCB) | link |
   | `CCBTraceParent` down an inside broker's upstream registration | same as the target rule; the inside broker configured that upstream | link |
   | `CCB_REVERSE_CONNECT` hello | never read | — |
   | CCB_REQUEST ad attributes from the requester | never read for tracing | — |

3. **Only one trust decision per RPC, at the CEDAR layer.** The cedar server
   hook (§8.1) decides parent or link when it starts the RPC span; the broker's
   `ccb.request` is simply a child of whatever span its context carries. The
   library never sees a raw remote context from a client.

4. **The broker forwards its own context, never the received one** (§4.1), so
   an untrusted client's context reaches the target only as the trace the
   broker chose to root.

5. **When a security ad and an ambient context disagree** (an inside broker's
   `ServeConn` of a forwarded connection, upstream.go:81, runs under the
   upstream broker's context, and the next-hop CCB_REQUEST on it carries the
   client's), the per-RPC context from the authenticated handshake is the
   parent and the ambient one a link.

6. **What a span never carries**: the connect id (`ClaimId` is a secret the
   target presents to prove the reverse connection answers this request), peer
   identities, addresses, `Name` (it embeds a peer description), error
   messages. The library's result types have no field for any of them
   (trace.go), so an adapter cannot record them by accident.

---

## 6. Library and daemon

The broker library (package `ccbserver`, the module root) imports no tracing
library: hosts embed it (`golang-collector` serves CCB on its own socket via
`RegisterOn`) and choose their own. `TestLibraryImportsNoTracingSDK`
(trace_test.go) fails if `go.opentelemetry.io` enters its import graph.

The pattern is classad dbrpc's `ServeOptions.TraceRequest`: the library calls
typed hooks at its span points and reports typed results; the embedder makes
spans.

| Piece | Package | Imports otel |
|---|---|---|
| `Tracing` hooks; `TracedRequest`/`RequestResult`, `TracedRelay`/`RelayResult`, `TracedRegister`/`RegisterResult`; `TraceOutcome` | `ccbserver` (trace.go) | no |
| `Hooks(tp)` adapter, `Start` (OTLP/HTTP exporter, sampler), `ReadTokenFile` | `tracing/` | yes |
| knobs, startup, shutdown flush | `cmd/htc-ccb/tracing.go` | yes |
| no-op for `-tags notracing` | `cmd/htc-ccb/tracing_off.go` | no |

One departure from dbrpc: the `Request` hook *returns a context*, and the
library serves the rest of the request under it, so `ccb.relay` is a child of
`ccb.request`. dbrpc's hook cannot replace the handler's context, which makes
its span a sibling of the handler's work.

Phase 2 adds two functions to `Tracing`, with no otel types in either:

```go
// Inject reports the span context ctx carries, for the forwarded
// CCBTraceParent. Mirrors dbrpc.WithTraceContext.
Inject func(ctx context.Context) (TraceContext, bool)

// Remote returns ctx carrying t as a remote span context -- the parent
// for an inbound relay hop (phase 3), or a link when trusted is false.
Remote func(ctx context.Context, t TraceContext, trusted bool) context.Context
```

where `TraceContext` is `{TraceID [16]byte; SpanID [8]byte; Flags byte}`, the
same layout as `dbrpc.TraceContext` and OpenTelemetry's types, so conversion
copies arrays. If cedar exports such a type, the library uses cedar's.

**Binary size.** The OTLP/HTTP exporter brings in protobuf, the OTLP protos and
gRPC (for status types): the linux/amd64 htc-ccb grows from 25.4 MB to
35.3 MB (14.1 MB to 18.8 MB gzipped; `CGO_ENABLED=0 -trimpath`, measured on
this change). That matters for a broker staged over SSH. `-tags notracing`
builds without it, at the size before; the staged helper `htc-ccb-splice` does
not link it at all. Whether staged and release
builds should default to `notracing` is open.

---

## 7. Configuration

Consistent with htcondordb's `HTCONDORDB_OTEL_*` and the API server.

| Knob | Phase | Meaning |
|---|---|---|
| `CCB_OTEL_ENDPOINT` | 1 | OTLP/HTTP base URL; spans go to `<url>/v1/traces`. Unset: nothing is installed and no hook is set. |
| `CCB_OTEL_SAMPLE_RATIO` | 1 | Fraction of operations that start a trace of their own, in [0,1]. Default 0. The sampler is `ParentBased(TraceIDRatioBased(ratio))`, which at 0 is htcondordb's `ParentBased(NeverSample)`: the broker records only inside traces a trusted caller sampled. |
| `CCB_OTEL_TOKEN_FILE` | 1 | Bearer token for the collector, read once at startup. |
| `CCB_OTEL_TRUSTED_PEERS` | 2 | Identities whose CEDAR trace context is honored as a parent (§5). Empty with tracing on: no client context is a parent; all become links. |

The token file is read with `droppriv.OpenAsRoot` and nothing else
(tracing/tokenfile.go). Under `condor_master` the daemon runs with a lowered
effective uid and root in its real and saved uids, so the open runs as root;
the daemon's own uid is never tried first. `OpenMaybeAsRoot` is not used: it
would read a file the daemon's uid can reach, and such a file is one the daemon
could rewrite. The file must be a regular file with no group or other
permission bits, owned by root when the process can become root and by the
process's own uid only when it cannot (an unprivileged container). Mode and
owner come from the open descriptor. Errors name the path and the problem and
never the contents. A token file that fails these checks leaves tracing off.
The daemon warns when a token would go over `http://`.

---

## 8. What CCB needs from cedar

cedar keeps no otel dependency either; everything below is plain types and
function hooks.

### 8.1 Server: one hook per RPC, whose context the handler runs under

```go
// On cedarserver.Server.
TraceRequest func(ctx context.Context, r TracedRequest) (context.Context, func(TraceResult))

type TracedRequest struct {
	Command       int
	Raw           bool          // HandleRaw: no handshake, Trace is never set
	Trace         TraceContext  // from the security-negotiation ad; zero if absent or malformed
	Peer          string        // Conn.AuthorizationUser()
	Authenticated bool
	AuthMethod    string        // "", "SSL", "IDTOKENS", ...
	Resumed       bool          // session resumption rather than a full handshake
	Encrypted     bool
	Integrity     bool
	Handshake     time.Duration // accept to end of handshake
}

type TraceResult struct {
	Denied   bool  // refused by the server's Authorizer before dispatch
	Err      bool  // handler returned an error other than KeepOpen
	KeepOpen bool  // handler kept the connection (a relay, a registration)
}
```

Requirements:

1. **The returned context is the handler's context.** The broker's
   `ccb.request` must be a child of cedar's RPC span, and `Inject` must see it.
   (dbrpc's hook cannot do this; CCB needs it.)
2. **Called after the handshake, before authorization**, so a request the
   server's Authorizer refuses is still traced, with `Denied` set.
3. **An early finish.** `handleRegister` and a proxy `handleRequest` return
   only when their connection closes (days, or the life of a job). cedar needs
   `(*Conn).FinishTrace()`, idempotent, which reports `TraceResult` then;
   handler return reports it otherwise. The broker calls it where its own
   request span ends (at the reply).
4. **Raw commands** (`CCB_REVERSE_CONNECT`) may call the hook with `Raw: true`
   so the hop is countable, but cedar never parses a context for them.
5. **Strict parsing** of the security-ad attribute; malformed is absent.
6. **Kept-alive follow-on commands** (`Conn.KeepAlive`) are separate RPCs, each
   with its own call.

### 8.2 Client: attach the caller's context, and report per-RPC phases

1. **Propagation.** An option taking an extractor,
   `func(ctx) (TraceContext, bool)`, as dbrpc's `WithTraceContext` does. cedar
   adds the context to the security-negotiation ad on *every* handshake,
   including a resumed session, and only when it is valid and sampled. This
   covers `ccb.Dial` → broker, `ccb.OutboundConnect` → next hop
   (outbound.go:97), the listener's registration, and the end-to-end command
   to the target.
2. **Per-RPC client info hook**, called with the caller's context:
   `ClientTrace func(ctx, ClientRPC) func(ClientResult)` reporting the dial
   (and whether it went through shared port or CCB), resumed vs full
   handshake, auth method, and the handshake time.
3. **CCB dial phases in `ccb.Dial`** (requester.go): which broker won the
   Happy-Eyeballs race (requester.go:135-220), mode (standard, proxy, nested),
   time to the broker's reply, and time waiting for the reverse connection
   (`acceptReversed`, requester.go:418). These are the requester's half of the
   broker's `ccb.await_ms`.

### 8.3 `ccb.Listener`: read `CCBTraceParent` and trace the reverse connect

1. `const AttrCCBTraceParent = "CCBTraceParent"` beside `AttrCCBRoute`
   (ccb.go:78), with `FormatTraceParent(TraceContext) string` and
   `ParseTraceParent(string) (TraceContext, bool)`.
2. `InboundMeta.Trace TraceContext` and `InboundMeta.TraceProtected bool`
   (the registration session had integrity protection), filled in
   `brokerReg.handleRequest` (listener.go:431-436). The inside broker's
   handler (upstream.go:64) passes them to `Tracing.Remote`.
3. `ListenerConfig.TraceReverseConnect func(ctx, TracedReverseConnect)
   (context.Context, func(ReverseConnectResult))`, called in
   `brokerReg.handleRequest` (listener.go:383) with `Trace`, `TraceProtected`,
   `Proxied` (the `CCBProxyMode` flag, listener.go:398), and reporting the
   dial time (listener.go:409), the hello write (:418), and the outcome. No
   address in either type.

### 8.4 Not needed

- Nothing new on the CCB_REQUEST the requester sends (§4.2).
- Nothing in the `CCB_REVERSE_CONNECT` hello: raw, unauthenticated, and C++
  peers build it from a fixed list.
- No change to the target's result report.

---

## 9. Testing

Phase 1: trace_test.go drives real standard and proxy rendezvous through the
broker with a recording `Tracing` and checks outcomes, modes, ccbids, the
relay's byte counts, that the relay hook gets the request hook's context, that
a request is reported before its relay ends, and that empty hooks change
nothing. tracing/tracing_test.go checks span names, kinds, parentage, status,
that no peer identity reaches an attribute, that ratio 0 roots nothing but
records under a sampled parent, and the token file rules.

Phase 2 and 3 add: a Go client → Go broker → Go target rendezvous that yields
one trace with the four spans of §1; the same through a C++ broker (target leg
unparented, command span still joined); untrusted and unauthenticated contexts
producing links; and a malformed `CCBTraceParent` ignored.
