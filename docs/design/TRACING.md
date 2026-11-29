# OpenTelemetry tracing for the broker

Status: phases 1, 2 and 3 are implemented. Phase 1 (hooks in the library,
exporter in the daemon) needed nothing from cedar. Phases 2 and 3 use the
per-command trace context that the Go CEDAR library (`github.com/htcondor/cedar`)
added in v0.7.19; §8 describes that API as it shipped and where it differs
from what this document first asked for. §2 lists what is left and why.

Line references in §3 and §4 are to this repository and cedar v0.7.18 at the
commit that added this file, and to the HTCondor C++ tree at `04ee392241`.
The API in §6 and §8 is cedar v0.7.19.

---

## 1. What one traced connection looks like

A client reaching a daemon behind NAT makes one logical RPC, but it spans three
processes and, in proxy mode, four connections:

```
client                         broker (htc-ccb)                    target (EP daemon)
  │  CCB_REQUEST ───────────────▶ CCB_REQUEST (cedar command span)   │
  │  (TraceParent in the CEDAR    └ ccb.request                      │
  │   security ad)                   lookup, limits                  │
  │                                  forward ── registration conn ──▶ ccb.reverse_connect
  │                                  (CCBTraceParent in the ad)       │  dial back
  │                                  await ◀── result / reverse conn ─┘
  │  ◀── reply ──────────────────────┘
  │                                  ccb.relay (proxy mode only, lasts as long as the connection)
  │  real command, end-to-end CEDAR handshake ─────────────────────▶ DC_NOP (cedar command span)
  │  (TraceParent in that handshake's security ad)
```

The result is one trace: the client's span is the root, the broker's command
span is its child and `ccb.request` the command span's, the target's
reverse-connect span is `ccb.request`'s child, and the target's span for the
real command is the client's child. This is the tree the tests record for a
proxied connection with every session authenticated and encrypted, the broker
and the target at sample ratio 0 (so each span below exists because the trace
reached it), and the client sampling:

```
DC_NOP [client]                              client: tracing.ClientCommandHook
  CCB_REQUEST [server] (remote parent)       broker: cedar command span, parent from the handshake
    ccb.request [internal]                   broker
      ccb.reverse_connect [client] (remote)  target: parent from CCBTraceParent
      ccb.relay [internal]                   broker: ends when the relayed connection closes
  DC_NOP [server] (remote parent)            target: parent from the end-to-end handshake
```

Through a recursive inbound tunnel (outside broker, inside broker, target) the
inside broker's work joins the same trace:

```
DC_NOP [client]
  CCB_REQUEST [server] (remote parent)       outside broker
    ccb.request [internal]                   outside broker, ccb.route_hops=1
      ccb.reverse_connect [client] (remote)  inside broker: its upstream registration
      ccb.inbound_relay [server] (remote)    inside broker: parent from CCBTraceParent
        ccb.reverse_connect [client] (remote)  target
        ccb.relay [internal]                 inside broker
      ccb.relay [internal]                   outside broker
  DC_NOP [server] (remote parent)            target
```

Two carriers make this work:

- **The CEDAR security-negotiation ad**, per RPC, for every hop that has its own
  handshake (client → broker, client → target, broker → next-hop broker). That
  is cedar's job (§8).
- **A new attribute in the CCB request ad the broker forwards to the target**,
  for the one hop that has no handshake: the target's persistent registration
  connection carries many requests over one session established days ago (§4).

---

## 2. Phases

| Phase | Needs | What it gives | State |
|---|---|---|---|
| 1 | nothing | Broker spans for requests, relays and registrations, rooted by the broker at `CCB_OTEL_SAMPLE_RATIO`. Off by default. | done |
| 2 | cedar server hook + client propagation | A cedar command span per command the broker serves, parented by the client's span when trusted; `ccb.request` and `ccb.register` its children; the forwarded `CCBTraceParent`; the next-hop `CCB_PROXY_CONNECT` handshake carrying the broker's span; `CCB_OTEL_TRUSTED_PEERS`. | done (cedar v0.7.19) |
| 3 | cedar `ccb.Listener` hook | The reverse-connect span, parented by the broker (`tracing.ReverseConnectHook`, for the inside broker's upstream registration and for any Go target); inside-CCB relay hops parented across brokers. | done (cedar v0.7.19) |

Left out, on purpose:

- **The registration link** (§3.1, "Phase 2 option"). It would keep each
  target's `ccb.register` span context for the life of the registration, often
  days, to link it from every request; the request already carries
  `ccb.target.age_s` and `ccb.target.idle_s`, which answer the question the
  link would. It was an option, not a requirement, and it can be added without
  changing anything here.
- **Rejected connections.** The per-network connection limiter refuses a
  connection at accept, before any command is read (`AdmitConnection`), so
  there is no command and no trace context to put a span on. The operation,
  relay and registration limits do refuse within a command, and show as
  `ccb.outcome=limited` on `ccb.request`, `ccb.proxy_connect` and
  `ccb.register` (phase 1). The bandwidth limit only slows a relay; its effect
  is the relay's duration against its byte counts.
- **A requester-side CCB span in cedar's `ccb.Dial`.** cedar reports the dial
  phases through `client.TraceResult.Dial.CCB` instead (§8.2), which
  `tracing.ClientCommandHook` records as attributes on the client's span.
- **The splice helper and raw `CCB_REVERSE_CONNECT`** stay untraced (§3.5).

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

Phase 2 option, not built (§2): when a `ccb.register` is recorded, keep its span
context on the target and add it as a **link** on each request forwarded down
it. Not a parent: the registration is not part of the request's causality.

With the cedar command hook installed, `ccb.register` is the child of the
`CCB_REGISTER` command span, and both end at the reply: `handleRegister` calls
`Conn.FinishTrace`, because the handler itself returns only when the
registration's connection closes.

### 3.2 Request brokering (CCB_REQUEST)

One span, `ccb.request`, from `handleRequest` (request.go:25, hook at
:26) until the requester is answered. It is an internal span under the cedar
command span `CCB_REQUEST` (§3.6), or a server span when nothing in the process
started a span before it (an embedding host whose command server is untraced). Its outcome names every way a request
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
| `ccb.inbound_relay` | `startInboundRelay`, proxy.go:212 (hook at :213) | An inside broker asked, over its upstream registration (upstream.go:57, handler :64, :74), to relay to the next hop. Same steps and outcomes as a proxy request, minus authorization. A server span parented on the upstream broker's `CCBTraceParent` (through `Tracing.Remote`) when the registration is encrypted, otherwise a root that links to it. It is a sibling of the inside broker's `ccb.reverse_connect`, not its child: cedar runs the listener's handler in its own goroutine without the hook's context. |
| `ccb.proxy_connect` | `handleProxyConnect`, outbound.go:117 (hook at :118) | CCB_PROXY_CONNECT. `ccb.transport` = direct or next_hop, `ccb.dial_ms` around `outbound.connect` (outbound.go:173); outcome unreachable when the dial fails. |
| `ccb.relay` | outbound.go:212 | As above. |

A next-hop transport (outbound.go:91) is itself a CEDAR client RPC
(`ccb.OutboundConnect`, outbound.go:97). With tracing on, `New` gives it a copy
of `OutboundNextHopSecurity` whose `TraceContext` is `Tracing.Inject`, so the
handshake carries this broker's `ccb.proxy_connect` span, and the next broker's
`CCB_PROXY_CONNECT` command span is its child when it trusts this broker. The
caller's config is not changed, and one that already sets `TraceContext` is
used as given.

### 3.4 The reverse-connect leg on the target

A target's registration and reverse connect are cedar's `ccb.Listener`, which
the broker uses only in its inside-CCB role (upstream.go:57). cedar calls
`ListenerConfig.TraceReverseConnect` for each forwarded request it acts on
(§8.3), and `tracing.ReverseConnectHook` records it:

```
ccb.reverse_connect [client] (child of the broker's ccb.request, or a link)
  dial MyAddress, or the broker in proxy mode (DialTimeout, default 30 s)
  write the CCB_REVERSE_CONNECT hello
  -- ends here, before the conn goes to the Handler and the result report
```

Attributes: `ccb.outcome` (ok, dial_failed, hello_failed), `ccb.proxied`,
`ccb.dial_ms`, `ccb.hello_ms`, `ccb.trace_context` (parent or link). cedar
reports both failures as `ErrorDial`; a failed hello is told from a failed
dial by a non-zero hello time, so on a clock too coarse to time the attempt a
failed hello reads as dial_failed. The span never records the requester's or
the broker's address (`TracedReverseConnect.Broker` is not used).

The broker installs the hook on its own upstream listener through
`Tracing.ReverseConnect`. A Go daemon that registers with a broker installs
`tracing.ReverseConnectHook(tp)` on its listener and `tracing.CommandHook(tp,
...)` on its command server to get the target half of §1.

### 3.5 Raw CCB_REVERSE_CONNECT and the splice helper

`handleReverseConnect` (proxy.go:265) is a raw command: no handshake, no
authentication. It gets no span of its own; its arrival ends the await in
`ccb.request`. It never reads a trace context (§5). cedar calls the command
hook for it with `Raw` set; `tracing.CommandHook` returns no span for a raw
command. The handler calls `Conn.FinishTrace` once it has handed the
connection over, so a host hook that does count raw commands sees it end then
rather than when the relay closes.

### 3.6 Command spans

With `Tracing.Command` set, `New` installs it as its cedar server's
`TraceCommand`, and every command the broker serves gets a server span named
for the command (`CCB_REQUEST`, `CCB_REGISTER`, `CCB_PROXY_CONNECT`,
`CCB_GET_TUNNEL_ADDRESS`, `DC_SEC_QUERY`, ...). It starts at the handshake
(`Negotiation.HandshakeStart`), so a refused command still shows its handshake,
and it is where the trust decision of §5 is made. The handler runs under it, so
`ccb.request`, `ccb.proxy_connect` and `ccb.register` are its internal children.

Attributes: `rpc.system=htcondor_cedar`, `rpc.method`, `cedar.command` (the
number), `cedar.authenticated`, `cedar.encrypted`, `cedar.session_resumed`,
`cedar.auth_method` (when authenticated), `cedar.handshake_ms`,
`cedar.trace_context` (parent or link, when the peer sent one),
`cedar.follow_on` and `cedar.sequence` (a follow-on command on a kept-alive
connection); at the end `cedar.outcome` (ok, denied, canceled, handler),
`cedar.bytes_sent`, `cedar.bytes_received`, and `cedar.kept_open`,
`cedar.keep_alive` or `cedar.finished_early`.

A handler that serves its connection for as long as it lives ends its command
span early with `Conn.FinishTrace`: `handleRegister` at the reply, a proxied
`handleRequest` and `handleProxyConnect` once the requester is answered and the
relay begins, `handleReverseConnect` once it has delivered the connection. A
host that serves CCB on its own command server (`RegisterOn`) installs its own
hook there; the broker does not change a server it did not create.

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
  attributes (`CCBRoute`, `CCBPriorHop`, `CCBProxyMode`): cedar's
  `ccb.AttrCCBTraceParent`, written with `ccb.SetTraceParent` and read with
  `ccb.TraceParentFromAd`.
- **Value.** A ClassAd string holding a W3C trace-context `traceparent`
  (version `00`, lowercase hex, 32-hex trace id, 16-hex span id, 2-hex flags).
  A string survives the old-ClassAd text wire format unchanged and needs no
  ClassAd type of its own. If cedar chooses the same text form for its
  security-ad attribute, both share one parser.
- **What is sent.** The broker's *own* `ccb.request` (or
  `ccb.inbound_relay`) span context, never the context it received
  (`Tracing.Inject` reads the span the request hook started). Only when that
  span is sampled, as dbrpc sends only sampled contexts (classad
  `dbrpc/frameext.go`, `WithTraceContext`); `ccb.SetTraceParent` enforces it.
  An unsampled request costs no bytes, and an untrusted caller's context is
  never forwarded verbatim.
- **Where it is written.** The two places the broker builds a forwarded
  request: `handleStandardRequest` (standard) and `proxyRelay` (proxy and relay
  hops), through `injectTraceParent` just before the write. Both build a fresh
  ad, so nothing from the requester's ad leaks through unless copied
  explicitly.
- **Parsing.** cedar's `rpctrace.ParseTraceParent`: version 00 exactly, or a
  later version whose first 55 characters have version 00's layout followed by
  `-`, as the W3C specification asks of an unknown version. Version `ff`,
  upper-case hex and all-zero ids are refused, and a refused value is absent.
  It is advisory and never changes how a request is served.

`tracestate` is not carried. Nothing in the pool uses vendor trace state, and
an attribute that only grows the ad has no reader.

### 4.2 Hop by hop

| Hop | Carrier | Phase |
|---|---|---|
| client → entry broker | cedar security ad (`TraceParent`) of the CCB_REQUEST handshake | 2 |
| broker → target (standard or proxy) | `CCBTraceParent` in the forwarded ad, on the registration connection | 2 writes, 3 reads |
| outer broker → inside broker (recursive inbound tunnel) | `CCBTraceParent` in the ad forwarded down the inside broker's upstream registration; read by cedar's listener, passed in `InboundMeta.Trace` and to `Tracing.Remote` | 3 |
| inside broker → next target | that broker's own `ccb.inbound_relay` context, in its forwarded ad | 2 writes, 3 reads |
| inside broker → next-hop broker (outbound) | cedar security ad of the CCB_PROXY_CONNECT handshake (`OutboundNextHopSecurity.TraceContext`) | 2 |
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

The Go side is equally tolerant: cedar's listener reads the forwarded ad by
name and a listener older than v0.7.19 ignores `CCBTraceParent`, and the Go
broker reads requests by name (request.go:29-61). `TestCppShapedTargetIgnoresTraceParent`
registers a target that reads only what `HandleCCBRequest` reads and builds its
hello and result from scratch, and checks the rendezvous through a traced
broker works and that `CCBTraceParent` is the only attribute tracing adds to
the forwarded ad. `TestUntracedBrokerLeavesTargetLegUnparented` stands in for
a C++ broker (no `CCBTraceParent`): the target's reverse connect is unparented,
and its command span still joins the client's trace through the end-to-end
handshake.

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
   | client's security ad on CCB_REQUEST (READ, often unauthenticated) | cedar trusts it (`TracedCommand.Trusted`: the session authenticated its peer and is encrypted) **and** the identity matches `CCB_OTEL_TRUSTED_PEERS` | link |
   | requester's security ad on CCB_PROXY_CONNECT (DAEMON) | same rule; normally a trusted inside broker | link |
   | the connection's context on a follow-on command of a kept-alive connection | never: it belongs to the command that opened the connection | link |
   | `CCBTraceParent` on the target's registration connection | the registration stream is encrypted (`TraceProtected`; with AES-GCM that is also integrity), so the ad came unaltered from the broker the target authenticated to and configured as its CCB | link |
   | `CCBTraceParent` down an inside broker's upstream registration | same as the target rule; the inside broker configured that upstream | link |
   | `CCB_REVERSE_CONNECT` hello | never read | — |
   | CCB_REQUEST ad attributes from the requester | never read for tracing | — |

   A span that links instead of taking a parent starts a trace of its own
   (`trace.WithNewRoot`), whatever its context carries, and the process's own
   sampler decides it. `TestBrokerHonoursContextOnlyFromAuthenticatedEncryptedTrustedPeers`
   sends a sampled context under each session policy: plain, encrypted only,
   authenticated only, authenticated and encrypted with no trusted peers, with
   peers that do not match, and with `*`; only the last is a parent.

3. **Only one trust decision per RPC, at the CEDAR layer.** cedar decides
   `Trusted` and puts the context on the handler's ctx only then;
   `tracing.CommandHook` narrows it to `CCB_OTEL_TRUSTED_PEERS` when it starts
   the command span; the broker's `ccb.request` is simply a child of whatever
   span its context carries. The hook also replaces the context cedar put on
   ctx (`rpctrace.ContextWithTraceContext`) with its own span, so nothing that
   forwards `rpctrace.TraceContextFromContext` passes the peer's on.

4. **The broker forwards its own context, never the received one** (§4.1), so
   an untrusted client's context reaches the target only as the trace the
   broker chose to root.

5. **When a security ad and an ambient context disagree** (an inside broker's
   `ServeConn` of a forwarded connection, upstream.go:81, runs under the
   upstream broker's context, and the next-hop CCB_REQUEST on it carries the
   client's), the per-RPC context from the authenticated handshake is the
   parent and the ambient one a link: the handler passes the forwarded
   `CCBTraceParent` to `Tracing.Remote` as untrusted, and the command span
   links to it.

6. **What a span never carries**: the connect id (`ClaimId` is a secret the
   target presents to prove the reverse connection answers this request), the
   registration cookie, session ids and keys, tokens, peer identities,
   addresses, `Name` (it embeds a peer description), error messages. The
   library's result types have no field for any of them (trace.go), so an
   adapter cannot record them by accident; cedar's `TracedCommand` does carry
   the peer's address and its `Negotiation` the identity, and the adapter
   reads only the booleans, the auth method and the handshake time from them.
   The tests check every recorded span against an allow-list of attribute
   keys and against the connect id, cookie, target name, session key and id,
   identity and addresses of the run (`assertPrivate`).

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
| `Hooks(tp, TrustedPeers(...))` adapter; the cedar adapters `CommandHook`, `ReverseConnectHook`, `ClientCommandHook`, `Inject`, `Remote`; `Start` (OTLP/HTTP exporter, sampler), `ReadTokenFile` | `tracing/` | yes |
| knobs, startup, shutdown flush | `cmd/htc-ccb/tracing.go` | yes |
| no-op for `-tags notracing` | `cmd/htc-ccb/tracing_off.go` | no |

One departure from dbrpc: the `Request` hook *returns a context*, and the
library serves the rest of the request under it, so `ccb.relay` is a child of
`ccb.request`. dbrpc's hook cannot replace the handler's context, which makes
its span a sibling of the handler's work.

Phases 2 and 3 add four fields to `Tracing`, with no otel types in any. The
trace context is cedar's `rpctrace.TraceContext` (`{TraceID [16]byte; SpanID
[8]byte; Flags byte}`, the layout of `dbrpc.TraceContext` and OpenTelemetry's
types, so conversion copies arrays):

```go
// Command is installed as TraceCommand on the cedar server New creates.
Command func(ctx context.Context, cmd cedarserver.TracedCommand) (context.Context, func(cedarserver.TraceResult))

// Inject reports the span context ctx carries, for the forwarded
// CCBTraceParent and the next-hop handshake. Mirrors dbrpc.WithTraceContext.
Inject func(ctx context.Context) (rpctrace.TraceContext, bool)

// Remote returns ctx carrying t: the parent of the next span when trusted,
// otherwise a link on it (an inbound relay hop's CCBTraceParent).
Remote func(ctx context.Context, t rpctrace.TraceContext, trusted bool) context.Context

// ReverseConnect is installed as TraceReverseConnect on an inside broker's
// upstream listener.
ReverseConnect func(ctx context.Context, r ccb.TracedReverseConnect) func(ccb.ReverseConnectResult)
```

`Remote` hands a link to the adapter as a context value that the next span
started (the command span, or `ccb.inbound_relay`) takes and clears, so its
children do not repeat it.

**Cost when off.** Every trace site is a nil check of `Tracing` or of the one
field it uses; `Conn.FinishTrace` on an untraced command is a nil check in
cedar. `TestTracingOffAddsNoAllocations` runs the request, registration,
inject, remote and finish sites with a nil and an empty `Tracing` under
`testing.AllocsPerRun` and requires zero allocations, and checks the forwarded
ad gains nothing. The relay's copy loop has no trace site at all: the relay
hook runs once when a splice starts and once when it ends.

**Binary size.** The OTLP/HTTP exporter brings in protobuf, the OTLP protos and
gRPC (for status types): the linux/amd64 htc-ccb grows from 25.4 MB to
35.3 MB (14.1 MB to 18.8 MB gzipped; `CGO_ENABLED=0 -trimpath`, measured on
this change). That matters for a broker staged over SSH. `-tags notracing`
builds without it, at the size before; the staged helper `htc-ccb-splice` does
not link it at all. Whether staged and release
builds should default to `notracing` is open. Phases 2 and 3 add no module:
the cedar packages they use were already linked.

---

## 7. Configuration

Consistent with htcondordb's `HTCONDORDB_OTEL_*` and the API server.

| Knob | Phase | Meaning |
|---|---|---|
| `CCB_OTEL_ENDPOINT` | 1 | OTLP/HTTP base URL; spans go to `<url>/v1/traces`. Unset: nothing is installed and no hook is set. |
| `CCB_OTEL_SAMPLE_RATIO` | 1 | Fraction of operations that start a trace of their own, in [0,1]. Default 0. The sampler is `ParentBased(TraceIDRatioBased(ratio))`, which at 0 is htcondordb's `ParentBased(NeverSample)`: the broker records only inside traces a trusted caller sampled. |
| `CCB_OTEL_TOKEN_FILE` | 1 | Bearer token for the collector, read once at startup. |
| `CCB_OTEL_TRUSTED_PEERS` | 2 | Identities whose CEDAR trace context is honored as a parent (§5), separated by commas or white space: a full identity (`condor@pool.example.org`), `*@domain` for every identity in a domain, or `*` for any peer. Matching is exact and case-sensitive, against the identity cedar reports (`Negotiation.User`). The peer must also have authenticated over an encrypted session, whatever the list says. Empty with tracing on: no client context is a parent; all become links. |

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

## 8. What cedar provides (v0.7.19)

This section first specified what CCB needed from cedar. cedar v0.7.19 (cedar
PR #129, `protocol/RPC_TRACING.md` in that repository) shipped it, with no otel
dependency: plain types and function hooks, and `rpctrace.TraceContext` as the
one trace-context type. Below is the API as it shipped; each **Differs**
note is a place where this document asked for something else.

### 8.1 Server: one hook per command, whose context the handler runs under

```go
// On cedarserver.Server.
TraceCommand func(ctx context.Context, cmd TracedCommand) (context.Context, func(TraceResult))

type TracedCommand struct {
	Command     int
	Peer        string                        // the peer's network ADDRESS
	Raw         bool                          // no handshake: no Negotiation, no Trace
	FollowOn    bool                          // a command on a kept-alive connection after the first
	Sequence    int                           // 0 for the handshake's command, n for the nth follow-on
	Negotiation *security.SecurityNegotiation // User, NegotiatedAuth, Authentication, Encryption,
	                                          // SessionResumed, HandshakeStart, HandshakeDuration; nil if Raw
	Trace       rpctrace.TraceContext         // what the peer sent; zero if none or malformed
	Trusted     bool                          // valid, and the session authenticated and is encrypted
}

type TraceResult struct {
	Class         rpctrace.ErrorClass // ok, denied, canceled, handler
	KeptOpen      bool                // the handler took the connection over (KeepOpen)
	KeepAlive     bool                // the handler asked for a follow-on (Conn.KeepAlive)
	FinishedEarly bool                // reported by Conn.FinishTrace
	BytesSent     uint64              // during the command, handshake excluded
	BytesReceived uint64
}
```

1. **The returned context is the handler's context**, so the broker's
   `ccb.request` is a child of the command span and `Inject` sees it. It may
   only add values: a returned context whose `Done` channel is not cedar's (a
   deadline, a cancel) is ignored and the handler gets cedar's.
2. **When it is called.** **Differs:** this document asked for the hook after
   the handshake and before authorization, with `Denied` set later. cedar
   authorizes inside the handshake, so a refused command is reported after the
   refusal, with `Class` `ErrorDenied`; `Negotiation.HandshakeStart` lets the
   hook start the span when the handshake did, which `tracing.CommandHook`
   does. A handshake that fails before the command is known is not reported.
   The broker's own authorization (`s.authorize`) runs in its handlers and
   shows as `ccb.outcome=denied` with the command's class `handler`.
3. **An early finish:** `(*Conn).FinishTrace()`, idempotent, safe from any
   goroutine, a nil check when untraced.
4. **Raw commands** call the hook with `Raw` set and nothing parsed.
5. **Strict parsing** of the `TraceParent` security-ad attribute (§4.1), read
   only when a hook is set (`Authenticator.WantTraceContext`).
6. **Kept-alive follow-on commands** (`Conn.KeepAlive`) are separate commands,
   each with its own call, `FollowOn` set and `Sequence` counting from 1. A
   follow-on is a bare command integer on the established session, so it
   carries no context of its own: cedar reports the connection's context in
   `Trace` but never puts it on the follow-on's ctx, and `tracing.CommandHook`
   records it as a link on a span the broker roots, never as a parent. None of
   the broker's own handlers asks for a follow-on; a host's may.
7. **Trust.** cedar decides `Trusted` (authenticated and encrypted, which with
   AES-GCM binds the handshake ad into the session's integrity check) and puts
   the context on ctx only then; the hook may narrow it. **Differs:** this
   document asked for `Peer` as the authorized identity and separate
   `Authenticated`, `AuthMethod`, `Resumed`, `Encrypted`, `Integrity` and
   `Handshake` fields; cedar gives the address in `Peer` and the rest in
   `Negotiation` (no separate integrity flag: cedar's only cipher is AES-GCM).
   The adapter records neither `Peer` nor `Negotiation.User`.

### 8.2 Client: attach the caller's context, and report per-command phases

1. **Propagation:** `security.SecurityConfig.TraceContext func(context.Context)
   (rpctrace.TraceContext, bool)`. cedar sends the context it returns as the
   `TraceParent` attribute of the ad that opens the command, on a full
   handshake and on a resumed one, only when it is valid and sampled. It is
   carried to the broker leg of a CCB dial (`ccb/brokerconfig.go`), so it
   covers `ccb.Dial` → broker, `ccb.OutboundConnect` → next hop, and the
   end-to-end command to the target. The broker sets it on its next-hop config
   (§3.3) and not on its upstream registration, which is not part of any
   request.
2. **Per-command client hook:** `client.ClientConfig.TraceCommand func(ctx,
   TracedCommand) (context.Context, func(TraceResult))`, around
   `ConnectAndAuthenticateWithConfig`, reported at the first `Close`.
   `TraceResult` carries the `Class`, `Dial` (`DialInfo`: `Route` direct /
   shared_port / ccb, `Address`, `SharedPortID`, `Duration`, `Attempts`,
   `CCB`), the `Negotiation` and the bytes. `tracing.ClientCommandHook`
   records it without the addresses or the error. **Differs:** there is no
   such hook on `ccb.OutboundConnect`, so the broker's next-hop dial is timed
   by `ccb.dial_ms` on its own `ccb.proxy_connect` span.
3. **CCB dial phases:** `client.DialInfo.CCB` is `ccb.DialInfo`, filled by
   `ccb.Dial` through `DialOptions.Info`: `Broker` (the winning broker's
   address, not recorded), `Mode` (standard, streaming, nested),
   `BrokersTried`, `BrokerDial` (connect and handshake), `BrokerReply` (request
   to reply; 0 when the reverse connection came first) and `AcceptWait`
   (request to the reverse connection, standard mode). They are the
   requester's half of the broker's `ccb.await_ms`, recorded as
   `ccb.dial.mode`, `ccb.dial.brokers_tried`, `ccb.dial.broker_dial_ms`,
   `ccb.dial.broker_reply_ms` and `ccb.dial.accept_wait_ms`.

### 8.3 `ccb.Listener`: read `CCBTraceParent` and trace the reverse connect

1. `ccb.AttrCCBTraceParent = "CCBTraceParent"`, with
   `ccb.SetTraceParent(ad, rpctrace.TraceContext) bool` (writes only a valid,
   sampled context) and `ccb.TraceParentFromAd(ad)`. **Differs:** this
   document named them `FormatTraceParent` and `ParseTraceParent` in `ccb`;
   the text form is `rpctrace.TraceContext.TraceParent()` and
   `rpctrace.ParseTraceParent`, shared with the security-ad attribute.
2. `InboundMeta.Trace` and `InboundMeta.TraceProtected`. **Differs:**
   `TraceProtected` reports that the registration stream is *encrypted*
   (`Stream.IsEncrypted`), which with AES-GCM implies the integrity protection
   this document asked about.
3. `ListenerConfig.TraceReverseConnect func(ctx, TracedReverseConnect)
   func(ReverseConnectResult)`, called before the dial, with ctx carrying the
   forwarded context only when it is protected. `TracedReverseConnect` has
   `Broker` (an address; not recorded), `Proxied`, `Trace` and
   `TraceProtected`; `ReverseConnectResult` has `Class` (`ErrorNone`, or
   `ErrorDial` for a failed dial *or* hello), `Dial`, `HelloWritten` and
   `Hello`, reported before the connection goes to the handler. **Differs:**
   the hook returns no context, and the handler is started in its own
   goroutine without one, so work the handler does (an inside broker's
   `ccb.inbound_relay`) cannot be the reverse connect's child; it is parented
   on `InboundMeta.Trace` instead, a sibling (§3.3).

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

Phases 2 and 3 (tracing/e2e_test.go, tracing/cedar_test.go, trace_cedar_test.go)
run real rendezvous with a client, the broker and a target each on its own
TracerProvider, recording into one span recorder:

- `TestBrokeredStandardConnectionIsOneTrace` and
  `TestBrokeredProxyConnectionIsOneTrace`: the trees of §1, one trace ID, the
  target's `InboundMeta.Trace` being the broker's `ccb.request` span (never the
  client's), the command span ending at the reply, and the relay's
  `ccb.relay.bytes_to_target` and `ccb.relay.bytes_to_requester` equal to the
  bytes the client's own stream sent and received through it.
- `TestInboundTunnelHopIsParentedAcrossBrokers` and
  `TestOutboundNextHopIsTheProxyConnectsChild`: the inbound tunnel tree of §1,
  and an outbound chain whose exit broker's `CCB_PROXY_CONNECT` is the entry
  broker's `ccb.proxy_connect`'s child.
- `TestUntracedBrokerLeavesTargetLegUnparented`: the C++-broker case (no
  `CCBTraceParent`): target leg unparented, command span still joined.
- `TestCppShapedTargetIgnoresTraceParent`: a target that reads only what
  C++ reads still works through a traced broker; `CCBTraceParent` is the only
  addition to the forwarded ad.
- `TestBrokerHonoursContextOnlyFromAuthenticatedEncryptedTrustedPeers`,
  `TestUntrustedClientContextReachesTargetOnlyAsTheBrokersTrace`,
  `TestCommandHookTrust`, `TestReverseConnectHook`, `TestRemoteLinksOnlyTheNextSpan`,
  `TestCommandHookRatioZeroRecordsOnlyTrustedParents`: untrusted,
  unauthenticated, unencrypted, unlisted and follow-on contexts produce links
  on new roots, never parents.
- `assertPrivate`, run on every recorded span in those tests: an allow-list of
  attribute keys, and no connect id, registration cookie, target name, session
  key or id, identity or address in any value, name or status.
- `TestTracingOffAddsNoAllocations` (§6), `TestTraceParentIsForwardedOnlyWhenSampled`,
  `TestCommandHookSpansEndAtTheReply`, `TestNextHopSecurityLeavesTheCallersConfig`,
  and `TestTraceProxyRequestAndRelay`'s relay duration bounds.

A malformed `CCBTraceParent` is refused by cedar's parser, which cedar's own
`TestParseTraceParent` and `TestTraceParentAd` cover; nothing in this
repository parses the attribute.
